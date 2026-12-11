import "server-only";
import { Readable } from "node:stream";
import { TooLargeError } from "./storage";
import { TransferError } from "./transfer.service";
import { UnauthorizedError } from "@/server/modules/auth/session";
import { ForbiddenError, isIpAccessDenied } from "@/server/modules/teams/context";
import { logger } from "@/server/infrastructure/logger/logger";

const log = logger.child({ module: "transfers-http" });

export function json(status: number, body: unknown, headers?: HeadersInit) {
  return Response.json(body, { status, headers: { "Cache-Control": "no-store", ...headers } });
}

export function transferErrorResponse(err: unknown): Response {
  if (err instanceof TransferError) return json(err.status, { error: err.message });
  if (err instanceof TooLargeError) return json(413, { error: err.message });
  if (err instanceof UnauthorizedError) return json(401, { error: "Unauthorized" });
  if (err instanceof ForbiddenError) return json(403, { error: err.message });
  if (isIpAccessDenied(err)) return json(403, { error: err.message });
  log.error("transfer request failed", { error: String(err) });
  return json(500, { error: "Internal error" });
}

export function bearer(request: Request): string | null {
  const h = request.headers.get("authorization") ?? "";
  const m = /^Bearer\s+(\S+)$/i.exec(h);
  return m ? m[1]! : null;
}

/**
 * Browser endpoints here authenticate with the session cookie, which a
 * cross-site page can make the browser send. SameSite=Lax already withholds
 * it from cross-site POSTs; this refuses them outright as well.
 */
export function assertSameOrigin(request: Request) {
  const site = request.headers.get("sec-fetch-site");
  if (site && site !== "same-origin") throw new TransferError("Cross-site request refused", 403);
  const origin = request.headers.get("origin");
  if (origin) {
    const host = request.headers.get("x-forwarded-host") ?? request.headers.get("host");
    if (!host || new URL(origin).host !== host) throw new TransferError("Cross-site request refused", 403);
  }
}

export function fileResponse(
  stream: import("node:fs").ReadStream,
  size: number,
  headers: Record<string, string> = {},
) {
  return new Response(Readable.toWeb(stream) as ReadableStream<Uint8Array>, {
    status: 200,
    headers: {
      "Content-Type": "application/octet-stream",
      "Content-Length": String(size),
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...headers,
    },
  });
}
