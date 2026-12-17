"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { requirePermission } from "@/server/modules/teams/context";
import { logger } from "@/server/infrastructure/logger/logger";
import { MAINTENANCE_LIMITS } from "@/lib/maintenance";

const log = logger.child({ module: "maintenance-actions" });

export interface MaintenanceActionState {
  ok?: boolean;
  error?: string;
  preview?: string;
}

function fail(err: unknown): MaintenanceActionState {
  if (err instanceof Error && err.name === "MaintenanceError") return { error: err.message };
  if (err instanceof Error && err.name === "ForbiddenError") {
    return { error: "You do not have permission to do that" };
  }
  log.error("maintenance action failed", { error: String(err) });
  return { error: "Something went wrong" };
}

function revalidate() {
  revalidatePath("/dashboard/maintenance");
  revalidatePath("/dashboard/devices", "layout");
  revalidatePath("/dashboard/alerts");
}

/** `datetime-local` values are entered as UTC (the form says so). */
const utcDate = z
  .string()
  .trim()
  .regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?$/, "Use a date and time")
  .transform((v) => new Date(`${v.length === 16 ? `${v}:00` : v}Z`))
  .refine((d) => !Number.isNaN(d.getTime()), "Invalid date");

const optionalDate = z
  .union([z.literal(""), utcDate])
  .optional()
  .transform((v) => (v === "" || v === undefined ? null : v));

const idList = z.array(z.string().min(1).max(64)).max(1000);

const windowSchema = z.object({
  name: z.string().trim().min(1, "Name is required").max(MAINTENANCE_LIMITS.nameMax),
  description: z.string().trim().max(MAINTENANCE_LIMITS.descriptionMax).default(""),
  scope: z.enum(["ALL", "GROUPS", "DEVICES"]),
  groupIds: idList,
  deviceIds: idList,
  kind: z.enum(["ONE_OFF", "RECURRING"]),
  startsAt: optionalDate,
  endsAt: optionalDate,
  cron: z.string().trim().max(120).optional().default(""),
  durationMinutes: z
    .union([z.literal(""), z.coerce.number().int("Duration must be whole minutes")])
    .optional()
    .transform((v) => (v === "" || v === undefined ? null : v)),
  until: optionalDate,
  suppressAlerts: z.boolean(),
});

function parseForm(formData: FormData) {
  return windowSchema.safeParse({
    name: formData.get("name") ?? "",
    description: formData.get("description") ?? "",
    scope: formData.get("scope"),
    groupIds: formData.getAll("groupIds").map(String).filter(Boolean),
    deviceIds: formData.getAll("deviceIds").map(String).filter(Boolean),
    kind: formData.get("kind"),
    startsAt: formData.get("startsAt")?.toString() ?? "",
    endsAt: formData.get("endsAt")?.toString() ?? "",
    cron: formData.get("cron")?.toString() ?? "",
    durationMinutes: formData.get("durationMinutes")?.toString() ?? "",
    until: formData.get("until")?.toString() ?? "",
    suppressAlerts: formData.get("suppressAlerts") === "on",
  });
}

function toInput(v: z.infer<typeof windowSchema>) {
  return {
    name: v.name,
    description: v.description,
    scope: v.scope,
    groupIds: v.groupIds,
    devicePublicIds: v.deviceIds,
    kind: v.kind,
    startsAt: v.startsAt,
    endsAt: v.endsAt,
    cron: v.cron || null,
    durationMinutes: v.durationMinutes,
    until: v.until,
    suppressAlerts: v.suppressAlerts,
  };
}

export async function saveWindowAction(
  _prev: MaintenanceActionState,
  formData: FormData,
): Promise<MaintenanceActionState> {
  const ctx = await requirePermission("maintenance:manage");
  const parsed = parseForm(formData);
  if (!parsed.success) return { error: parsed.error.issues[0]?.message ?? "Invalid input" };

  const rawId = formData.get("id")?.toString() ?? "";
  const id = rawId ? z.string().min(1).max(64).safeParse(rawId) : null;
  if (id && !id.success) return { error: "Invalid window" };

  const service = await import("@/server/modules/maintenance/maintenance.service");
  const actor = { userId: ctx.user.id, teamId: ctx.team.id };
  try {
    if (id) await service.updateWindow(actor, id.data, toInput(parsed.data));
    else await service.createWindow(actor, toInput(parsed.data));
    revalidate();
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

const idSchema = z.string().min(1).max(64);

export async function setWindowStateAction(
  windowId: string,
  op: "enable" | "disable" | "end" | "delete",
): Promise<MaintenanceActionState> {
  const ctx = await requirePermission("maintenance:manage");
  const id = idSchema.safeParse(windowId);
  const which = z.enum(["enable", "disable", "end", "delete"]).safeParse(op);
  if (!id.success || !which.success) return { error: "Invalid request" };

  const service = await import("@/server/modules/maintenance/maintenance.service");
  const actor = { userId: ctx.user.id, teamId: ctx.team.id };
  try {
    if (which.data === "enable" || which.data === "disable") {
      await service.setWindowEnabled(actor, id.data, which.data === "enable");
    } else if (which.data === "end") {
      await service.endWindowNow(actor, id.data);
    } else {
      await service.deleteWindow(actor, id.data);
    }
    revalidate();
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

const quickSchema = z.object({
  target: z.discriminatedUnion("kind", [
    z.object({ kind: z.literal("device"), deviceId: idSchema }),
    z.object({ kind: z.literal("group"), groupId: idSchema }),
  ]),
  hours: z.coerce.number().int(),
});

/** "Start maintenance now for N hours" on a device or a group. */
export async function startMaintenanceNowAction(
  target: { kind: "device"; deviceId: string } | { kind: "group"; groupId: string },
  hours: number,
): Promise<MaintenanceActionState> {
  const ctx = await requirePermission("maintenance:manage");
  const parsed = quickSchema.safeParse({ target, hours });
  if (!parsed.success) return { error: "Invalid request" };

  const service = await import("@/server/modules/maintenance/maintenance.service");
  try {
    await service.startMaintenanceNow(
      { userId: ctx.user.id, teamId: ctx.team.id },
      parsed.data.target.kind === "device"
        ? { devicePublicId: parsed.data.target.deviceId }
        : { groupId: parsed.data.target.groupId },
      parsed.data.hours,
    );
    revalidate();
    return { ok: true };
  } catch (err) {
    return fail(err);
  }
}

/** Live preview of a recurring window's next occurrences. */
export async function previewRecurringAction(
  cron: string,
  durationMinutes: number,
): Promise<MaintenanceActionState> {
  await requirePermission("maintenance:manage");
  const c = z.string().trim().min(1).max(120).safeParse(cron);
  const d = z.number().int().min(1).max(MAINTENANCE_LIMITS.maxDurationMinutes).safeParse(durationMinutes);
  if (!c.success) return { error: "Enter a cron expression" };
  const { cronFns } = await import("@/server/modules/maintenance/maintenance.service");
  const { upcomingOccurrences, formatUtc } = await import("@/lib/maintenance");
  const now = new Date();
  if (!cronFns.next(c.data, now)) return { error: "Invalid cron expression" };
  const runs = upcomingOccurrences(
    {
      id: "preview",
      enabled: true,
      scope: "ALL",
      groupIds: [],
      deviceIds: [],
      kind: "RECURRING",
      startsAt: null,
      endsAt: null,
      cron: c.data,
      durationMinutes: d.success ? d.data : 60,
      until: null,
    },
    now,
    cronFns,
    3,
  );
  return {
    ok: true,
    preview: runs.map((o) => `${formatUtc(o.start).replace(" UTC", "")} → ${formatUtc(o.end).slice(11)}`).join(" · "),
  };
}
