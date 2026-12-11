import { NextResponse, type NextRequest } from "next/server";
import { auth } from "@/auth";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const SESSION_COOKIES = ["authjs.session-token", "__Secure-authjs.session-token"];

/**
 * Where requireUser() sends a request whose session cookie decrypts but was
 * refused: signed out everywhere, or the user no longer exists. The proxy
 * only checks the JWT itself, so without clearing the cookie here it would
 * keep bouncing /login back to /dashboard.
 *
 * The cookie is cleared only if the session really is refused. Otherwise a
 * link from another site to this URL would sign the visitor out.
 *
 * A static segment, so it takes precedence over Auth.js's [...nextauth].
 */
export async function GET(request: NextRequest) {
  const session = await auth();
  if (session?.user?.id) {
    return NextResponse.redirect(new URL("/dashboard", request.url));
  }

  const response = NextResponse.redirect(new URL("/login?error=SessionEnded", request.url));
  response.headers.set("Cache-Control", "no-store");
  for (const { name } of request.cookies.getAll()) {
    if (!SESSION_COOKIES.some((base) => name === base || name.startsWith(`${base}.`))) continue;
    // Same attributes Auth.js set, or the browser treats it as another cookie.
    response.cookies.set(name, "", {
      path: "/",
      maxAge: 0,
      httpOnly: true,
      sameSite: "lax",
      secure: name.startsWith("__Secure-"),
    });
  }
  return response;
}
