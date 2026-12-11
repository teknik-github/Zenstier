import { NextResponse, type NextRequest } from "next/server";
import { getToken } from "next-auth/jwt";

/**
 * Route redirection plus security headers.
 *
 * The session check verifies the JWT rather than merely noting that a cookie
 * exists. Presence alone is not enough: `requireUser()` validates the token and
 * redirects to /login when it fails, while this proxy sends anyone holding a
 * cookie from /login to /dashboard — so a stale or tampered cookie bounces
 * between the two forever and the browser gives up with ERR_TOO_MANY_REDIRECTS,
 * with no way out but clearing site data by hand.
 *
 * Verifying costs a JWE decrypt and no database round trip, so the proxy stays
 * cheap. It is still NOT an authorisation boundary: every Server Action, Route
 * Handler and page performs its own permission check, because Server Actions
 * are reachable by direct POST regardless of what matches here.
 */
const SESSION_COOKIES = [
  "authjs.session-token",
  "__Secure-authjs.session-token",
];

const PUBLIC_PATHS = ["/login", "/register", "/invite"];

function buildCsp(nonce: string, isDev: boolean, isSecure: boolean): string {
  return [
    "default-src 'self'",
    // 'strict-dynamic' lets Next's bootstrap script load its own chunks while
    // still rejecting anything an injection would add.
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${isDev ? " 'unsafe-eval'" : ""}`,
    // Tailwind and next/font emit inline <style>; nonce-ing every one of them
    // is not reliable, and inline CSS is a far weaker vector than inline JS.
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' blob: data:",
    "font-src 'self' data:",
    // Same-origin only: the SSE stream and Server Actions both live here.
    // Dev additionally needs the HMR websocket, which 'self' does not cover.
    `connect-src 'self'${isDev ? " ws: wss:" : ""}`,
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "worker-src 'self' blob:",
    // Only when the connection is ALREADY TLS. Sent over plain HTTP it makes
    // the browser rewrite every subresource to https:// and the page breaks —
    // which is exactly what happens on a LAN deployment without a certificate.
    ...(isSecure ? ["upgrade-insecure-requests"] : []),
  ].join("; ");
}

export async function proxy(request: NextRequest) {
  const { pathname } = request.nextUrl;

  const isPublic = PUBLIC_PATHS.some((p) => pathname.startsWith(p));

  const nonce = Buffer.from(crypto.randomUUID()).toString("base64");
  const isDev = process.env.NODE_ENV === "development";
  // Trust the forwarded header first: behind a TLS-terminating proxy the
  // request reaches Next as plain HTTP.
  const isSecure =
    request.headers.get("x-forwarded-proto") === "https" ||
    request.nextUrl.protocol === "https:";
  const csp = buildCsp(nonce, isDev, isSecure);

  // Every session cookie the browser sent, chunks included: Auth.js splits a
  // large JWT into `<name>.0`, `<name>.1`, … and getToken reassembles them.
  const sentCookies = request.cookies
    .getAll()
    .map((c) => c.name)
    .filter((name) =>
      SESSION_COOKIES.some((base) => name === base || name.startsWith(`${base}.`)),
    );

  // Verify whichever cookie is actually present instead of predicting its
  // name from `isSecure`. Auth.js picks the `__Secure-` name from its own view
  // of the origin (AUTH_URL or the forwarded protocol), and the name doubles as
  // the JWE salt. Behind a TLS proxy that omits X-Forwarded-Proto the two
  // disagree, a valid session fails to decrypt, and every login bounces
  // straight back to /login.
  let hasSession = false;
  for (const base of SESSION_COOKIES) {
    if (!sentCookies.some((n) => n === base || n.startsWith(`${base}.`))) continue;
    // A malformed cookie makes decryption throw rather than return null.
    const token = await getToken({
      req: request,
      secret: process.env.AUTH_SECRET,
      secureCookie: base.startsWith("__Secure-"),
    }).catch(() => null);
    if (token) {
      hasSession = true;
      break;
    }
  }
  // Expired, tampered with, or signed by a previous AUTH_SECRET. Clearing it
  // is what stops the browser resending it on every subsequent request.
  const staleCookies = hasSession ? [] : sentCookies;

  const applySecurityHeaders = (response: NextResponse) => {
    response.headers.set("Content-Security-Policy", csp);
    response.headers.set("X-Content-Type-Options", "nosniff");
    response.headers.set("X-Frame-Options", "DENY");
    response.headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
    response.headers.set(
      "Permissions-Policy",
      "camera=(), microphone=(), geolocation=(), interest-cohort=()",
    );
    // HSTS is meaningless (and per RFC 6797 must be ignored) over plain HTTP,
    // and pinning a bare LAN IP to HTTPS would lock the dashboard out.
    if (isSecure && !isDev) {
      response.headers.set(
        "Strict-Transport-Security",
        "max-age=63072000; includeSubDomains; preload",
      );
    }
    for (const name of staleCookies) {
      // Must match the attributes Auth.js set, or the browser treats this as a
      // different cookie: path "/" (without it the default path is the
      // request's directory), and Secure for `__Secure-` names, which
      // browsers refuse to set or overwrite otherwise.
      response.cookies.set(name, "", {
        path: "/",
        maxAge: 0,
        httpOnly: true,
        sameSite: "lax",
        secure: name.startsWith("__Secure-"),
      });
    }
    return response;
  };

  if (!hasSession && !isPublic) {
    const url = new URL("/login", request.url);
    url.searchParams.set("callbackUrl", pathname);
    return applySecurityHeaders(NextResponse.redirect(url));
  }

  if (hasSession && isPublic && pathname !== "/invite") {
    return applySecurityHeaders(
      NextResponse.redirect(new URL("/dashboard", request.url)),
    );
  }

  // Next reads the nonce back off the request headers to stamp its own tags.
  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("x-nonce", nonce);
  requestHeaders.set("Content-Security-Policy", csp);

  return applySecurityHeaders(
    NextResponse.next({ request: { headers: requestHeaders } }),
  );
}

export const config = {
  matcher: [
    /*
     * Everything except Next internals, static assets and the auth API
     * (which must stay reachable while logged out). Prefetches are skipped:
     * they render no document and would only burn nonces.
     *
     * /api/v1 is excluded as a whole. Its clients authenticate with bearer
     * tokens (API tokens, agent transfer tokens), not cookies, so the redirect
     * to /login would break them; every route there authenticates itself.
     * Being outside the proxy also spares uploads from the proxy's request
     * body buffering, which truncates bodies over 10 MB.
     */
    {
      source:
        "/((?!api/auth|api/v1/|_next/static|_next/image|favicon.ico|.*\\.(?:svg|png|jpg|jpeg|gif|webp|ico)$).*)",
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
};
