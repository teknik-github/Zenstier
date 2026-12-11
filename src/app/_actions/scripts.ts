"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { requirePermission } from "@/server/modules/teams/context";
import { logger } from "@/server/infrastructure/logger/logger";
import {
  ScriptError,
  createScript,
  runScript,
  setScriptArchived,
  updateScript,
} from "@/server/modules/scripts/script.service";
import {
  runScriptSchema,
  scriptInputSchema,
} from "@/server/modules/scripts/script.schema";

const log = logger.child({ module: "script-actions" });

export interface ScriptFormState {
  ok?: boolean;
  error?: string;
  scriptId?: string;
  version?: number;
  /** False when a save changed nothing. */
  changed?: boolean;
}

function message(err: unknown): string {
  if (err instanceof ScriptError) return err.message;
  if (err instanceof Error && err.name === "ForbiddenError") {
    return "You do not have permission to do that";
  }
  throw err;
}

/** The editor posts parameter definitions as JSON in a hidden field. */
function readScriptForm(formData: FormData) {
  let parameters: unknown;
  try {
    parameters = JSON.parse(formData.get("parameters")?.toString() || "[]");
  } catch {
    return { success: false as const, error: "Parameter definitions are not valid JSON" };
  }
  const parsed = scriptInputSchema.safeParse({
    name: formData.get("name"),
    description: formData.get("description")?.toString() ?? "",
    interpreter: formData.get("interpreter"),
    body: formData.get("body")?.toString() ?? "",
    parameters,
  });
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    const where = issue?.path[0] === "parameters" && typeof issue.path[1] === "number"
      ? `Parameter ${issue.path[1] + 1}: `
      : "";
    return { success: false as const, error: `${where}${issue?.message ?? "Invalid input"}` };
  }
  return { success: true as const, data: parsed.data };
}

export async function createScriptAction(
  _prev: ScriptFormState,
  formData: FormData,
): Promise<ScriptFormState> {
  const ctx = await requirePermission("script:manage");
  const parsed = readScriptForm(formData);
  if (!parsed.success) return { error: parsed.error };

  try {
    const script = await createScript(ctx.user.id, ctx.team.id, parsed.data);
    revalidatePath("/dashboard/scripts");
    return { ok: true, scriptId: script.id, version: 1, changed: true };
  } catch (err) {
    return { error: message(err) };
  }
}

export async function updateScriptAction(
  _prev: ScriptFormState,
  formData: FormData,
): Promise<ScriptFormState> {
  const ctx = await requirePermission("script:manage");
  const scriptId = formData.get("scriptId")?.toString() ?? "";
  const baseVersion = Number(formData.get("baseVersion"));
  if (!scriptId || !Number.isInteger(baseVersion)) return { error: "Invalid request" };

  const parsed = readScriptForm(formData);
  if (!parsed.success) return { error: parsed.error };

  try {
    const result = await updateScript(ctx.user.id, ctx.team.id, scriptId, baseVersion, parsed.data);
    revalidatePath("/dashboard/scripts");
    revalidatePath(`/dashboard/scripts/${scriptId}`);
    return { ok: true, scriptId, version: result.version, changed: result.changed };
  } catch (err) {
    return { error: message(err) };
  }
}

export async function setScriptArchivedAction(
  scriptId: string,
  archived: boolean,
): Promise<ScriptFormState> {
  const ctx = await requirePermission("script:manage");
  try {
    await setScriptArchived(ctx.user.id, ctx.team.id, z.string().min(1).parse(scriptId), archived === true);
    revalidatePath("/dashboard/scripts");
    revalidatePath(`/dashboard/scripts/${scriptId}`);
    return { ok: true };
  } catch (err) {
    return { error: message(err) };
  }
}

export interface RunScriptResult {
  ok: boolean;
  error?: string;
  script?: { id: string; name: string; version: number };
  batchId?: string;
  dispatched: { deviceId: string; commandId: string }[];
  skipped: { deviceId: string; reason: string }[];
  /** Set when the team's approval policy held the run; nothing was sent. */
  approval?: { requestId: string; expiresAt: string; reasons: string[] };
}

/**
 * Runs a saved script, from the run dialog or the console's `run` built-in.
 *
 * `ref` is a script id or name. Running a script is running a command, so it
 * needs command:execute and nothing more; script:manage only governs what the
 * script contains.
 */
export async function runScriptAction(
  ref: string,
  input: {
    version?: number;
    parameters?: Record<string, unknown>;
    deviceIds?: string[];
    groupId?: string | null;
    broadcast?: boolean;
    timeoutMs?: number;
  },
): Promise<RunScriptResult> {
  const ctx = await requirePermission("command:execute");

  const parsed = runScriptSchema.safeParse({
    version: input.version,
    parameters: input.parameters ?? {},
    // A group broadcast resolves its own targets server-side.
    deviceIds: input.groupId ? [] : (input.deviceIds ?? []),
    groupId: input.groupId ?? null,
    broadcast: input.broadcast ?? false,
    timeoutMs: input.timeoutMs ?? 60_000,
  });
  if (!parsed.success || typeof ref !== "string" || !ref) {
    return {
      ok: false,
      error: parsed.error?.issues[0]?.message ?? "Invalid request",
      dispatched: [],
      skipped: [],
    };
  }

  try {
    const { script, outcome } = await runScript(ctx.user.id, ctx.team.id, ref, parsed.data);
    revalidatePath("/dashboard/history");
    // Spread so any field dispatchCommand adds to its outcome reaches the UI.
    return { ...outcome, ok: true, script };
  } catch (err) {
    log.warn("script run rejected", { error: String(err) });
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Dispatch failed",
      dispatched: [],
      skipped: [],
    };
  }
}
