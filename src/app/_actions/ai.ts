"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { requirePermission } from "@/server/modules/teams/context";
import { AiError } from "@/server/modules/ai/provider";
import {
  deleteSession,
  getSessionDetail,
  listSessions,
  renameSession,
  type SessionDetail,
  type SessionListItem,
} from "@/server/modules/ai/session.service";
import {
  acceptMemory,
  addMemory,
  deleteMemory,
  listMemory,
  updateMemory,
} from "@/server/modules/ai/memory.service";
import { dismissProposal, runProposal, type ProposalView } from "@/server/modules/ai/proposal.service";
import { updateAiSettings } from "@/server/modules/ai/settings.service";

/*
 * Every action authorises itself: Server Actions are reachable by direct
 * POST. Sessions and proposals are scoped to the caller (team + user) inside
 * the services; memory edits check `ai:manage_memory` for team notes there.
 */

type Result<T = object> = ({ ok: true } & T) | { ok: false; error: string };

function fail(err: unknown): { ok: false; error: string } {
  if (err instanceof AiError || err instanceof z.ZodError) {
    return { ok: false, error: err instanceof z.ZodError ? (err.issues[0]?.message ?? "Invalid input") : err.message };
  }
  return { ok: false, error: err instanceof Error ? err.message : "Something went wrong" };
}

const id = z.string().min(1).max(64);

// ── Sessions ────────────────────────────────────────────────────────────────

export async function listAiSessionsAction(query?: string): Promise<Result<{ sessions: SessionListItem[] }>> {
  const ctx = await requirePermission("ai:use");
  try {
    const q = z.string().max(100).optional().parse(query);
    return { ok: true, sessions: await listSessions({ userId: ctx.user.id, teamId: ctx.team.id }, { query: q }) };
  } catch (err) {
    return fail(err);
  }
}

export async function getAiSessionAction(sessionId: string): Promise<Result<{ detail: SessionDetail }>> {
  const ctx = await requirePermission("ai:use");
  try {
    return { ok: true, detail: await getSessionDetail({ userId: ctx.user.id, teamId: ctx.team.id }, id.parse(sessionId)) };
  } catch (err) {
    return fail(err);
  }
}

export async function renameAiSessionAction(sessionId: string, title: string): Promise<Result> {
  const ctx = await requirePermission("ai:use");
  try {
    await renameSession({ userId: ctx.user.id, teamId: ctx.team.id }, id.parse(sessionId), z.string().max(200).parse(title));
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

export async function deleteAiSessionAction(sessionId: string): Promise<Result> {
  const ctx = await requirePermission("ai:use");
  try {
    await deleteSession({ userId: ctx.user.id, teamId: ctx.team.id }, id.parse(sessionId));
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

// ── Proposals ───────────────────────────────────────────────────────────────

export interface RunProposalState {
  ok: boolean;
  error?: string;
  proposal?: ProposalView;
  dispatched: { deviceId: string; commandId: string }[];
  skipped: { deviceId: string; reason: string }[];
  approval?: { requestId: string; expiresAt: string; reasons: string[] };
}

/**
 * The human half of a proposal: runs it on the targets the member chose,
 * through dispatchCommand, as that member. Needs `command:execute`.
 */
export async function runAiProposalAction(
  proposalId: string,
  deviceIds: string[],
  target: { groupId?: string | null; broadcast?: boolean } = {},
): Promise<RunProposalState> {
  const ctx = await requirePermission("command:execute");
  try {
    const parsedTarget = z
      .object({
        deviceIds: z.array(z.string().min(1).max(100)).max(500),
        groupId: z.string().min(1).max(64).nullable().optional(),
        broadcast: z.boolean().optional(),
      })
      .parse({ deviceIds, ...target });
    const { outcome, proposal } = await runProposal(
      { userId: ctx.user.id, teamId: ctx.team.id },
      id.parse(proposalId),
      parsedTarget,
    );
    revalidatePath("/dashboard/approvals");
    return {
      ok: true,
      proposal,
      dispatched: outcome.dispatched,
      skipped: outcome.skipped,
      approval: outcome.approval,
    };
  } catch (err) {
    return { ...fail(err), dispatched: [], skipped: [] };
  }
}

export async function dismissAiProposalAction(proposalId: string): Promise<Result> {
  const ctx = await requirePermission("ai:use");
  try {
    await dismissProposal({ userId: ctx.user.id, teamId: ctx.team.id }, id.parse(proposalId));
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

// ── Memory ──────────────────────────────────────────────────────────────────

export interface MemoryItem {
  id: string;
  scope: "TEAM" | "USER";
  status: "ACTIVE" | "PROPOSED";
  content: string;
  source: string;
  author: string | null;
  sessionId: string | null;
  createdAt: string;
  updatedAt: string;
}

export async function listAiMemoryAction(): Promise<Result<{ items: MemoryItem[]; canEditTeam: boolean }>> {
  const ctx = await requirePermission("ai:use");
  try {
    const rows = await listMemory(ctx.team.id, ctx.user.id);
    return {
      ok: true,
      canEditTeam: ctx.can("ai:manage_memory"),
      items: rows.map((r) => ({
        id: r.id,
        scope: r.scope,
        status: r.status,
        content: r.content,
        source: r.source,
        author: r.createdBy?.email ?? null,
        sessionId: r.sessionId,
        createdAt: r.createdAt.toISOString(),
        updatedAt: r.updatedAt.toISOString(),
      })),
    };
  } catch (err) {
    return fail(err);
  }
}

const memoryActor = (ctx: Awaited<ReturnType<typeof requirePermission>>) => ({
  userId: ctx.user.id,
  teamId: ctx.team.id,
  permissions: ctx.permissions,
});

export async function addAiMemoryAction(scope: "team" | "user", content: string): Promise<Result> {
  const ctx = await requirePermission("ai:use");
  try {
    await addMemory(memoryActor(ctx), {
      scope: z.enum(["team", "user"]).parse(scope),
      content: z.string().max(2000).parse(content),
      source: "user",
    });
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

export async function updateAiMemoryAction(memoryId: string, content: string): Promise<Result> {
  const ctx = await requirePermission("ai:use");
  try {
    await updateMemory(memoryActor(ctx), id.parse(memoryId), z.string().max(2000).parse(content));
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

export async function acceptAiMemoryAction(memoryId: string): Promise<Result> {
  const ctx = await requirePermission("ai:use");
  try {
    await acceptMemory(memoryActor(ctx), id.parse(memoryId));
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

export async function deleteAiMemoryAction(memoryId: string): Promise<Result> {
  const ctx = await requirePermission("ai:use");
  try {
    await deleteMemory(memoryActor(ctx), id.parse(memoryId));
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

// ── Team settings ───────────────────────────────────────────────────────────

export interface AiSettingsState {
  ok?: boolean;
  error?: string;
}

export async function updateAiSettingsAction(_prev: AiSettingsState, formData: FormData): Promise<AiSettingsState> {
  const ctx = await requirePermission("team:manage_settings");
  const num = (key: string) => {
    const v = formData.get(key)?.toString().trim();
    return v ? Number(v) : null;
  };
  try {
    await updateAiSettings(
      { userId: ctx.user.id, teamId: ctx.team.id },
      {
        model: formData.get("model")?.toString() ?? null,
        monthlyTokenQuota: formData.get("quotaEnabled") === "on" ? num("monthlyTokenQuota") : null,
        sessionRetentionDays: formData.get("retentionEnabled") === "on" ? num("sessionRetentionDays") : null,
        logAccess: formData.get("logAccess") === "on",
      },
    );
    revalidatePath("/dashboard/team/settings");
    revalidatePath("/dashboard/ai/usage");
    return { ok: true };
  } catch (err) {
    const f = fail(err);
    return { error: f.ok ? undefined : f.error };
  }
}
