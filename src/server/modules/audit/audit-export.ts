import "server-only";
import { z } from "zod";
import { AuditAction } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import {
  CSV_COLUMNS,
  csvRow,
  isAuditAction,
  iterateAudit,
  serializeAudit,
  type AuditFilter,
} from "./audit-log";

const log = logger.child({ module: "audit-export" });

export type ExportFormat = "csv" | "jsonl";

const DAY = /^\d{4}-\d{2}-\d{2}$/;

/** Query string of the dashboard's export form. "all"/blank mean no filter. */
export const exportQuerySchema = z
  .object({
    format: z.enum(["csv", "jsonl"]).default("csv"),
    from: z.string().regex(DAY, "from must be YYYY-MM-DD").optional(),
    to: z.string().regex(DAY, "to must be YYYY-MM-DD").optional(),
    action: z
      .string()
      .optional()
      .refine((v) => !v || v === "all" || isAuditAction(v), "Unknown action"),
    actor: z.string().trim().max(320).optional(),
  })
  .transform((q) => {
    const filter: AuditFilter = {
      // Whole UTC days, both ends inclusive, matching the timestamps shown.
      from: q.from ? new Date(`${q.from}T00:00:00.000Z`) : null,
      to: q.to ? new Date(Date.parse(`${q.to}T00:00:00.000Z`) + 86_400_000) : null,
      action: q.action && q.action !== "all" ? (q.action as AuditAction) : null,
      actor: q.actor && q.actor !== "all" ? q.actor : null,
    };
    return { format: q.format as ExportFormat, filter, range: { from: q.from, to: q.to } };
  })
  .refine((q) => !q.filter.from || !q.filter.to || q.filter.from < q.filter.to, {
    message: "The start date is after the end date",
  });

/**
 * Records the export, then streams it.
 *
 * The audit row is written before the first byte, so an export that is
 * aborted halfway is still on record: what matters is that someone pulled the
 * trail, not whether their download finished.
 */
export async function startAuditExport(
  actor: { userId: string; teamId: string; ipAddress: string | null; userAgent: string | null },
  query: z.output<typeof exportQuerySchema>,
): Promise<ReadableStream<Uint8Array>> {
  const { filter, format } = query;
  await prisma.auditLog.create({
    data: {
      userId: actor.userId,
      teamId: actor.teamId,
      action: AuditAction.AUDIT_EXPORTED,
      targetType: "team",
      targetId: actor.teamId,
      ipAddress: actor.ipAddress,
      userAgent: actor.userAgent,
      metadata: {
        format,
        from: query.range.from ?? null,
        to: query.range.to ?? null,
        action: filter.action ?? null,
        actor: filter.actor ?? null,
      },
    },
  });

  const rows = iterateAudit(actor.teamId, filter);
  const encoder = new TextEncoder();
  let headerSent = false;

  // Pull-based: the next page is read only when the client has taken the
  // previous one, so a slow download holds one page, not the table.
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        let chunk = "";
        if (!headerSent && format === "csv") chunk += CSV_COLUMNS.join(",") + "\r\n";
        headerSent = true;
        for (let i = 0; i < 200; i++) {
          const next = await rows.next();
          if (next.done) {
            if (chunk) controller.enqueue(encoder.encode(chunk));
            controller.close();
            return;
          }
          const event = serializeAudit(next.value);
          chunk += format === "csv" ? csvRow(event) : JSON.stringify(event) + "\n";
        }
        controller.enqueue(encoder.encode(chunk));
      } catch (err) {
        log.error("audit export failed", { teamId: actor.teamId, error: String(err) });
        controller.error(err);
      }
    },
    async cancel() {
      await rows.return(undefined);
    },
  });
}
