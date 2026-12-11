import { Readable } from "node:stream";
import { openReleaseBinary } from "@/server/modules/devices/agent-update.service";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/**
 * The current signed agent binary for an arch. Unauthenticated on purpose:
 * the binary is not secret, and agents verify it against the ed25519
 * signature they were built to trust, not against this server.
 */
export async function GET(_request: Request, { params }: { params: Promise<{ arch: string }> }) {
  const { arch } = await params;
  const release = await openReleaseBinary(arch);
  if (!release) return Response.json({ error: "No release" }, { status: 404 });
  return new Response(Readable.toWeb(release.stream) as ReadableStream<Uint8Array>, {
    headers: {
      "Content-Type": "application/octet-stream",
      "Content-Length": String(release.size),
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}
