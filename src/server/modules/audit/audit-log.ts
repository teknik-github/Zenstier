import "server-only";
import type { Prisma } from "@/generated/prisma/client";
import { AuditAction } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { auditDetail, auditLabel } from "@/lib/audit-descriptions";

/**
 * Reading the audit log in bulk: the dashboard export, `GET /api/v1/audit` and
 * the SIEM sinks all page through it the same way.
 *
 * Paging is keyset on (createdAt, id), never OFFSET, so a long export costs
 * the same per page at the end as at the start and rows written meanwhile
 * cannot shift a page boundary.
 */

export const AUDIT_ACTIONS = Object.values(AuditAction) as AuditAction[];

export function isAuditAction(value: string): value is AuditAction {
  return (AUDIT_ACTIONS as string[]).includes(value);
}

export interface AuditFilter {
  /** Inclusive. */
  from?: Date | null;
  /** Exclusive. */
  to?: Date | null;
  action?: AuditAction | null;
  /** Actor email. Matches former members too: the rows outlive membership. */
  actor?: string | null;
}

export interface AuditPosition {
  at: Date;
  id: string;
}

const ROW_INCLUDE = {
  user: { select: { id: true, email: true, name: true } },
} satisfies Prisma.AuditLogInclude;

export type AuditRow = Prisma.AuditLogGetPayload<{ include: typeof ROW_INCLUDE }>;

export function filterWhere(
  teamId: string,
  filter: AuditFilter,
): Prisma.AuditLogWhereInput {
  return {
    teamId,
    ...(filter.from || filter.to
      ? {
          createdAt: {
            ...(filter.from ? { gte: filter.from } : {}),
            ...(filter.to ? { lt: filter.to } : {}),
          },
        }
      : {}),
    ...(filter.action ? { action: filter.action } : {}),
    ...(filter.actor ? { user: { email: filter.actor } } : {}),
  };
}

/** Rows strictly after (asc) or before (desc) a position. */
function beyond(
  position: AuditPosition | null,
  order: "asc" | "desc",
): Prisma.AuditLogWhereInput {
  if (!position) return {};
  const cmp = order === "asc" ? "gt" : "lt";
  return {
    OR: [
      { createdAt: { [cmp]: position.at } },
      { createdAt: position.at, id: { [cmp]: position.id } },
    ],
  };
}

export async function readAuditPage(
  teamId: string,
  filter: AuditFilter,
  options: { after: AuditPosition | null; order: "asc" | "desc"; limit: number },
): Promise<AuditRow[]> {
  return prisma.auditLog.findMany({
    where: { AND: [filterWhere(teamId, filter), beyond(options.after, options.order)] },
    orderBy: [{ createdAt: options.order }, { id: options.order }],
    take: options.limit,
    include: ROW_INCLUDE,
  });
}

/**
 * Every matching row, oldest first, fetched a page at a time so an export of
 * the whole table never sits in memory at once.
 */
export async function* iterateAudit(
  teamId: string,
  filter: AuditFilter,
  pageSize = 500,
): AsyncGenerator<AuditRow> {
  let after: AuditPosition | null = null;
  for (;;) {
    const page = await readAuditPage(teamId, filter, { after, order: "asc", limit: pageSize });
    yield* page;
    if (page.length < pageSize) return;
    const last = page[page.length - 1]!;
    after = { at: last.createdAt, id: last.id };
  }
}

// ── Cursor ─────────────────────────────────────────────────────────────────

export function encodeCursor(row: { createdAt: Date; id: string }): string {
  return Buffer.from(`${row.createdAt.toISOString()}|${row.id}`).toString("base64url");
}

export function decodeCursor(cursor: string): AuditPosition | null {
  const raw = Buffer.from(cursor, "base64url").toString("utf8");
  const [iso, id] = raw.split("|", 2);
  if (!iso || !id) return null;
  const at = new Date(iso);
  if (Number.isNaN(at.getTime())) return null;
  return { at, id };
}

// ── Serialisation ──────────────────────────────────────────────────────────

/**
 * The public shape of one audit event: the export, the API and the sinks all
 * emit exactly this, so a receiver can consume any of them with one parser.
 */
export interface AuditEvent {
  /** Stable and unique. Receivers deduplicate on it. */
  id: string;
  time: string;
  action: string;
  /** Human-readable, as the dashboard shows it. */
  summary: string;
  detail: string;
  actor: { id: string; email: string; name: string | null } | null;
  target: { type: string | null; id: string | null };
  metadata: unknown;
  ipAddress: string | null;
  userAgent: string | null;
}

export function serializeAudit(row: AuditRow): AuditEvent {
  return {
    id: row.id,
    time: row.createdAt.toISOString(),
    action: row.action,
    summary: auditLabel(row.action),
    detail: auditDetail(row),
    actor: row.user ? { id: row.user.id, email: row.user.email, name: row.user.name } : null,
    target: { type: row.targetType, id: row.targetId },
    metadata: row.metadata ?? null,
    ipAddress: row.ipAddress,
    userAgent: row.userAgent,
  };
}

// ── CSV ────────────────────────────────────────────────────────────────────

export const CSV_COLUMNS = [
  "time",
  "action",
  "summary",
  "detail",
  "actor_email",
  "actor_name",
  "target_type",
  "target_id",
  "ip_address",
  "user_agent",
  "metadata",
  "id",
] as const;

/**
 * One CSV cell, safe to open in a spreadsheet.
 *
 * Audit rows carry attacker-influenced text — a command someone typed, a
 * device name, a User-Agent header — and a cell that starts with `=`, `+`,
 * `-`, `@`, tab or CR is evaluated as a formula by Excel, LibreOffice and
 * Sheets. Prefixing a quote makes it inert text (OWASP "CSV injection").
 */
export function csvCell(value: unknown): string {
  let text = value === null || value === undefined ? "" : String(value);
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return /[",\r\n]/.test(text) || text.startsWith("'")
    ? `"${text.replace(/"/g, '""')}"`
    : text;
}

export function csvRow(event: AuditEvent): string {
  return (
    [
      event.time,
      event.action,
      event.summary,
      event.detail,
      event.actor?.email ?? "",
      event.actor?.name ?? "",
      event.target.type ?? "",
      event.target.id ?? "",
      event.ipAddress ?? "",
      event.userAgent ?? "",
      event.metadata === null ? "" : JSON.stringify(event.metadata),
      event.id,
    ]
      .map(csvCell)
      .join(",") + "\r\n"
  );
}
