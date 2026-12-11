import "server-only";
import { Prisma } from "@/generated/prisma/client";
import { AuditAction, ScriptInterpreter } from "@/generated/prisma/enums";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import {
  dispatchCommand,
  type DispatchOrigin,
} from "@/server/modules/commands/command.service";
import { dispatchCommandSchema } from "@/server/modules/commands/command.schema";
import {
  MAX_COMMAND_LENGTH,
  normaliseBody,
  renderScriptCommand,
  scriptParamsSchema,
  validateParamValues,
  type Interpreter,
  type ScriptParam,
} from "@/lib/scripts";
import type { RunScriptInput, ScriptInput } from "./script.schema";

const log = logger.child({ module: "scripts" });

/** A failure the caller caused (bad input, stale edit, unknown script). */
export class ScriptError extends Error {
  constructor(
    message: string,
    readonly notFound = false,
  ) {
    super(message);
    this.name = "ScriptError";
  }
}

export function toDbInterpreter(i: Interpreter): ScriptInterpreter {
  return i === "bash" ? ScriptInterpreter.BASH : ScriptInterpreter.SH;
}

export function fromDbInterpreter(i: ScriptInterpreter): Interpreter {
  return i === ScriptInterpreter.BASH ? "bash" : "sh";
}

/**
 * Parameter definitions as stored. Re-validated on read, so a row edited by
 * hand in the database can never put an unchecked name on a command line.
 */
export function storedParams(json: unknown): ScriptParam[] {
  const r = scriptParamsSchema.safeParse(json);
  if (!r.success) {
    throw new ScriptError("This script version has invalid parameter definitions");
  }
  return r.data;
}

function isUniqueViolation(err: unknown) {
  return err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2002";
}

const PERSON = { select: { name: true, email: true } } as const;

export function listScripts(teamId: string, opts: { includeArchived?: boolean } = {}) {
  return prisma.script.findMany({
    where: { teamId, ...(opts.includeArchived ? {} : { archivedAt: null }) },
    orderBy: { name: "asc" },
    include: {
      createdBy: PERSON,
      versions: { orderBy: { version: "desc" }, take: 1, include: { author: PERSON } },
    },
  });
}

/** One script with every version, newest first. */
export function getScript(teamId: string, scriptId: string) {
  return prisma.script.findFirst({
    where: { id: scriptId, teamId },
    include: {
      createdBy: PERSON,
      versions: { orderBy: { version: "desc" }, include: { author: PERSON } },
    },
  });
}

/** Looks a script up by id or, failing that, by name. Always team-scoped. */
export async function findScript(teamId: string, ref: string) {
  return (
    (await prisma.script.findFirst({ where: { teamId, id: ref } })) ??
    (await prisma.script.findFirst({ where: { teamId, name: ref } }))
  );
}

export async function createScript(userId: string, teamId: string, input: ScriptInput) {
  try {
    return await prisma.$transaction(async (tx) => {
      const script = await tx.script.create({
        data: {
          teamId,
          createdById: userId,
          name: input.name,
          description: input.description,
          latestVersion: 1,
          versions: {
            create: {
              version: 1,
              body: normaliseBody(input.body),
              interpreter: toDbInterpreter(input.interpreter),
              parameters: input.parameters as Prisma.InputJsonValue,
              authorId: userId,
            },
          },
        },
      });
      await tx.auditLog.create({
        data: {
          userId,
          teamId,
          action: AuditAction.SCRIPT_CREATED,
          targetType: "script",
          targetId: script.id,
          metadata: { name: script.name, version: 1 },
        },
      });
      return script;
    });
  } catch (err) {
    if (isUniqueViolation(err)) {
      throw new ScriptError(`A script named ${input.name} already exists (it may be archived)`);
    }
    throw err;
  }
}

/**
 * Saves an edit. A change to the body, interpreter or parameters adds a new
 * immutable version; a name or description change alone does not.
 *
 * `baseVersion` is the version the editor was opened on. If someone saved in
 * the meantime the edit is refused rather than silently overwriting theirs.
 */
export async function updateScript(
  userId: string,
  teamId: string,
  scriptId: string,
  baseVersion: number,
  input: ScriptInput,
) {
  const current = await prisma.script.findFirst({
    where: { id: scriptId, teamId },
    include: { versions: { orderBy: { version: "desc" }, take: 1 } },
  });
  if (!current) throw new ScriptError("Script not found", true);
  if (current.archivedAt) throw new ScriptError("Restore the script before editing it");

  const stale = new ScriptError(
    `Someone saved v${current.latestVersion} since you opened this script. Reload and apply your change again.`,
  );
  if (current.latestVersion !== baseVersion) throw stale;

  const latest = current.versions[0];
  const body = normaliseBody(input.body);
  const interpreter = toDbInterpreter(input.interpreter);
  // Both sides go through the same schema, so key order matches even though
  // jsonb does not preserve it.
  const contentChanged =
    !latest ||
    latest.body !== body ||
    latest.interpreter !== interpreter ||
    JSON.stringify(storedParams(latest.parameters)) !== JSON.stringify(input.parameters);
  const renamed = current.name !== input.name;
  const metaChanged = renamed || (current.description ?? null) !== input.description;

  if (!contentChanged && !metaChanged) {
    return { script: current, version: current.latestVersion, changed: false };
  }

  const version = contentChanged ? current.latestVersion + 1 : current.latestVersion;
  try {
    await prisma.$transaction(async (tx) => {
      // Conditional on the version read above: of two concurrent saves, the
      // second matches nothing.
      const updated = await tx.script.updateMany({
        where: { id: current.id, teamId, latestVersion: baseVersion },
        data: { name: input.name, description: input.description, latestVersion: version },
      });
      if (updated.count === 0) throw stale;

      if (contentChanged) {
        await tx.scriptVersion.create({
          data: {
            scriptId: current.id,
            version,
            body,
            interpreter,
            parameters: input.parameters as Prisma.InputJsonValue,
            authorId: userId,
          },
        });
      }
      await tx.auditLog.create({
        data: {
          userId,
          teamId,
          action: AuditAction.SCRIPT_UPDATED,
          targetType: "script",
          targetId: current.id,
          metadata: {
            name: input.name,
            version,
            newVersion: contentChanged,
            ...(renamed ? { previousName: current.name } : {}),
          },
        },
      });
    });
  } catch (err) {
    if (isUniqueViolation(err)) {
      throw new ScriptError(
        renamed ? `A script named ${input.name} already exists (it may be archived)` : stale.message,
      );
    }
    throw err;
  }

  return { script: current, version, changed: true };
}

export async function setScriptArchived(
  userId: string,
  teamId: string,
  scriptId: string,
  archived: boolean,
) {
  const script = await prisma.script.findFirst({ where: { id: scriptId, teamId } });
  if (!script) throw new ScriptError("Script not found", true);
  if (Boolean(script.archivedAt) === archived) return;

  await prisma.$transaction([
    prisma.script.update({
      where: { id: script.id },
      data: { archivedAt: archived ? new Date() : null },
    }),
    prisma.auditLog.create({
      data: {
        userId,
        teamId,
        action: archived ? AuditAction.SCRIPT_ARCHIVED : AuditAction.SCRIPT_RESTORED,
        targetType: "script",
        targetId: script.id,
        metadata: { name: script.name, version: script.latestVersion },
      },
    }),
  ]);
}

/**
 * Runs a script version on devices or a group.
 *
 * The values are validated against that version's definitions, the version is
 * rendered into one wrapped shell command, and the result goes through
 * dispatchCommand like any typed command: same target checks, rate limit,
 * history rows and audit entry. The audit metadata names the script, version
 * and values.
 */
export async function runScript(
  userId: string,
  teamId: string,
  ref: string,
  input: RunScriptInput,
  origin: Omit<DispatchOrigin, "script"> = {},
) {
  const script = await findScript(teamId, ref);
  if (!script) throw new ScriptError("Script not found", true);
  if (script.archivedAt) throw new ScriptError(`${script.name} is archived`);

  const versionNo = input.version ?? script.latestVersion;
  const version = await prisma.scriptVersion.findUnique({
    where: { scriptId_version: { scriptId: script.id, version: versionNo } },
  });
  if (!version) throw new ScriptError(`${script.name} has no version ${versionNo}`, true);

  const params = storedParams(version.parameters);
  const values = validateParamValues(params, input.parameters);
  if (!values.ok) throw new ScriptError(values.error);

  const command = renderScriptCommand({
    name: script.name,
    version: version.version,
    interpreter: fromDbInterpreter(version.interpreter),
    body: version.body,
    params,
    values: values.values,
  });
  if (command.length > MAX_COMMAND_LENGTH) {
    throw new ScriptError(
      `The script with these values is ${command.length} characters; commands are limited to ${MAX_COMMAND_LENGTH}`,
    );
  }

  const dispatch = dispatchCommandSchema.safeParse({
    command,
    deviceIds: input.deviceIds,
    groupId: input.groupId ?? null,
    timeoutMs: input.timeoutMs,
    useBroadcastTopic: Boolean(input.broadcast && input.groupId),
  });
  if (!dispatch.success) {
    throw new ScriptError(dispatch.error.issues[0]?.message ?? "Invalid target");
  }

  const outcome = await dispatchCommand(userId, teamId, dispatch.data, {
    ...origin,
    script: {
      id: script.id,
      name: script.name,
      version: version.version,
      versionId: version.id,
      parameters: values.values,
    },
  });

  log.info("script dispatched", {
    scriptId: script.id,
    version: version.version,
    batchId: outcome.batchId,
  });

  return {
    script: { id: script.id, name: script.name, version: version.version },
    outcome,
  };
}

type ListedScript = Awaited<ReturnType<typeof listScripts>>[number];

/** REST representation. The body is included: reading it needs command:read. */
export function serializeScript(s: ListedScript) {
  const latest = s.versions[0];
  return {
    id: s.id,
    name: s.name,
    description: s.description,
    version: s.latestVersion,
    archived: Boolean(s.archivedAt),
    interpreter: latest ? fromDbInterpreter(latest.interpreter) : "sh",
    parameters: latest ? storedParams(latest.parameters) : [],
    body: latest?.body ?? "",
    createdAt: s.createdAt.toISOString(),
    updatedAt: s.updatedAt.toISOString(),
  };
}

/** Plain data for the run dialog: one version, with parsed definitions. */
export function runnableVersion(
  script: { id: string; name: string },
  version: { version: number; interpreter: ScriptInterpreter; body: string; parameters: unknown },
) {
  return {
    id: script.id,
    name: script.name,
    version: version.version,
    interpreter: fromDbInterpreter(version.interpreter),
    body: version.body,
    parameters: storedParams(version.parameters),
  };
}

/** Devices and broadcast groups the run dialog can target. */
export async function listRunTargets(teamId: string) {
  const [devices, groups] = await Promise.all([
    prisma.device.findMany({
      where: { teamId },
      orderBy: [{ status: "asc" }, { name: "asc" }],
      select: { deviceId: true, name: true, status: true },
    }),
    prisma.deviceGroup.findMany({
      where: { teamId },
      orderBy: { name: "asc" },
      select: { id: true, name: true, _count: { select: { devices: true } } },
    }),
  ]);
  return {
    devices: devices.map((d) => ({ deviceId: d.deviceId, name: d.name, status: d.status as string })),
    groups: groups.map((g) => ({ id: g.id, name: g.name, deviceCount: g._count.devices })),
  };
}
