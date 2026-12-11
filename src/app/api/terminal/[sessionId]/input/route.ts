import { z } from "zod";
import { assertSameOrigin } from "@/server/modules/transfers/http";
import { TransferError } from "@/server/modules/transfers/transfer.service";
import { MAX_INPUT_BYTES, sendInput, TerminalError } from "@/server/modules/terminal/terminal.service";
import { terminalContext, terminalErrorResponse } from "@/server/modules/terminal/http";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const inputSchema = z.discriminatedUnion("t", [
  // base64 of the raw bytes, so control sequences and UTF-8 survive intact.
  z.object({ t: z.literal("i"), d: z.string().min(1).max(Math.ceil((MAX_INPUT_BYTES * 4) / 3) + 4).base64() }),
  z.object({ t: z.literal("r"), cols: z.number().int().min(1).max(1000), rows: z.number().int().min(1).max(1000) }),
]);

/** Keystrokes and resizes for the caller's own terminal session. */
export async function POST(request: Request, { params }: { params: Promise<{ sessionId: string }> }) {
  try {
    try {
      assertSameOrigin(request);
    } catch (err) {
      if (err instanceof TransferError) throw new TerminalError(err.message, 403);
      throw err;
    }
    const ctx = await terminalContext("terminal:open");
    const parsed = inputSchema.safeParse(await request.json().catch(() => null));
    if (!parsed.success) throw new TerminalError("Invalid input");
    const { sessionId } = await params;
    await sendInput({ userId: ctx.user.id, teamId: ctx.team.id }, sessionId, parsed.data);
    return new Response(null, { status: 204 });
  } catch (err) {
    return terminalErrorResponse(err);
  }
}
