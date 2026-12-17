/**
 * Maintenance windows: which windows are open for a device at a moment, and
 * when the next ones open.
 *
 * Pure and import-free so the dashboard, the worker and the unit tests
 * (`node --experimental-strip-types src/lib/maintenance.test.mjs`) share one
 * implementation. Cron is injected (`CronFns`) so this file stays free of
 * cron-parser; the server wires it in modules/maintenance.
 *
 * Every time is UTC. A recurring window opens at each cron occurrence,
 * evaluated in UTC (as schedules are), and stays open for durationMinutes,
 * so a window that starts at 23:00 for three hours runs into the next day
 * and no window ever shifts or doubles on a daylight-saving change.
 */

export type MaintenanceScope = "ALL" | "GROUPS" | "DEVICES";
export type MaintenanceKind = "ONE_OFF" | "RECURRING";

export interface WindowSpec {
  id: string;
  enabled: boolean;
  scope: MaintenanceScope;
  /** Device group ids, for GROUPS. */
  groupIds: readonly string[];
  /** Internal device ids, for DEVICES. */
  deviceIds: readonly string[];
  kind: MaintenanceKind;
  startsAt: Date | null;
  endsAt: Date | null;
  cron: string | null;
  durationMinutes: number | null;
  /** Hard expiry of a recurring window: nothing is open at or after it. */
  until: Date | null;
}

export interface DeviceRef {
  id: string;
  groupIds: readonly string[];
}

export interface CronFns {
  /** The latest occurrence at or before `at`, or null. */
  prev(cron: string, at: Date): Date | null;
  /** The first occurrence strictly after `at`, or null. */
  next(cron: string, at: Date): Date | null;
}

export interface Occurrence {
  start: Date;
  end: Date;
}

/** Limits enforced on save, so one window cannot silence a fleet for good. */
export const MAINTENANCE_LIMITS = {
  /** Longest one-off window, and longest occurrence of a recurring one. */
  maxOneOffMinutes: 14 * 24 * 60,
  maxDurationMinutes: 24 * 60,
  minDurationMinutes: 5,
  /** "Start maintenance now" choices, hours. */
  quickHours: [1, 2, 4, 8, 24] as const,
  nameMax: 80,
  descriptionMax: 500,
} as const;

/** Whether the window covers the device at all, ignoring time. */
export function windowCovers(w: WindowSpec, device: DeviceRef): boolean {
  switch (w.scope) {
    case "ALL":
      return true;
    case "GROUPS":
      return device.groupIds.some((g) => w.groupIds.includes(g));
    case "DEVICES":
      return w.deviceIds.includes(device.id);
  }
}

function minEnd(end: Date, until: Date | null): Date {
  return until && until.getTime() < end.getTime() ? until : end;
}

/**
 * The occurrence open at `now`, if any. Start inclusive, end exclusive.
 *
 * For a recurring window only the latest occurrence at or before `now` can be
 * open: every occurrence lasts the same, so a later start always ends later.
 * Overlapping occurrences (an hourly cron with a 90 minute duration) thus
 * read as one long window.
 */
export function openOccurrence(w: WindowSpec, now: Date, cron: CronFns): Occurrence | null {
  if (!w.enabled) return null;
  const t = now.getTime();
  if (w.kind === "ONE_OFF") {
    if (!w.startsAt || !w.endsAt) return null;
    return w.startsAt.getTime() <= t && t < w.endsAt.getTime()
      ? { start: w.startsAt, end: w.endsAt }
      : null;
  }
  if (!w.cron || !w.durationMinutes || w.durationMinutes <= 0) return null;
  if (w.until && t >= w.until.getTime()) return null;
  const start = cron.prev(w.cron, now);
  if (!start) return null;
  const end = minEnd(new Date(start.getTime() + w.durationMinutes * 60_000), w.until);
  return start.getTime() <= t && t < end.getTime() ? { start, end } : null;
}

export interface ActiveWindow<W extends WindowSpec = WindowSpec> {
  window: W;
  occurrence: Occurrence;
}

/**
 * The windows open for a device at `now`, latest-ending first, so `[0]` says
 * how long the device stays in maintenance.
 */
export function activeWindows<W extends WindowSpec>(
  windows: readonly W[],
  device: DeviceRef,
  now: Date,
  cron: CronFns,
): ActiveWindow<W>[] {
  const out: ActiveWindow<W>[] = [];
  for (const w of windows) {
    if (!w.enabled || !windowCovers(w, device)) continue;
    const occurrence = openOccurrence(w, now, cron);
    if (occurrence) out.push({ window: w, occurrence });
  }
  return out.sort(
    (a, b) =>
      b.occurrence.end.getTime() - a.occurrence.end.getTime() || a.window.id.localeCompare(b.window.id),
  );
}

/** True when any open window covers the device. */
export function inMaintenance(
  windows: readonly WindowSpec[],
  device: DeviceRef,
  now: Date,
  cron: CronFns,
): boolean {
  return activeWindows(windows, device, now, cron).length > 0;
}

/**
 * The window's occurrences that have not ended by `now`, the open one first,
 * at most `limit`. A disabled window has none.
 */
export function upcomingOccurrences(
  w: WindowSpec,
  now: Date,
  cron: CronFns,
  limit = 3,
): Occurrence[] {
  if (!w.enabled || limit <= 0) return [];
  const t = now.getTime();
  if (w.kind === "ONE_OFF") {
    if (!w.startsAt || !w.endsAt || w.endsAt.getTime() <= t) return [];
    return [{ start: w.startsAt, end: w.endsAt }];
  }
  if (!w.cron || !w.durationMinutes || w.durationMinutes <= 0) return [];
  const out: Occurrence[] = [];
  const open = openOccurrence(w, now, cron);
  if (open) out.push(open);
  let cursor = now;
  // Bounded: a cron that never fires again returns null, and `limit` caps it.
  while (out.length < limit) {
    const start = cron.next(w.cron, cursor);
    if (!start) break;
    if (w.until && start.getTime() >= w.until.getTime()) break;
    out.push({
      start,
      end: minEnd(new Date(start.getTime() + w.durationMinutes * 60_000), w.until),
    });
    cursor = start;
  }
  return out;
}

/** The earliest moment after `now` at which the device is in a window. */
export function nextWindowStart(
  windows: readonly WindowSpec[],
  device: DeviceRef,
  now: Date,
  cron: CronFns,
): Date | null {
  let best: Date | null = null;
  for (const w of windows) {
    if (!w.enabled || !windowCovers(w, device)) continue;
    for (const o of upcomingOccurrences(w, now, cron, 2)) {
      const at = o.start.getTime() <= now.getTime() ? now : o.start;
      if (!best || at.getTime() < best.getTime()) best = at;
    }
  }
  return best;
}

/** True when the window can never open again (expired one-off or past until). */
export function isExpired(w: WindowSpec, now: Date): boolean {
  if (w.kind === "ONE_OFF") return Boolean(w.endsAt && w.endsAt.getTime() <= now.getTime());
  return Boolean(w.until && w.until.getTime() <= now.getTime());
}

export type ValidationResult = { ok: true } | { ok: false; error: string };

/**
 * Shape and length rules for a window about to be saved. Cron syntax is
 * checked by the caller (it needs the parser).
 */
export function validateWindow(
  w: Pick<WindowSpec, "kind" | "startsAt" | "endsAt" | "cron" | "durationMinutes" | "until" | "scope" | "groupIds" | "deviceIds">,
  now: Date,
): ValidationResult {
  const L = MAINTENANCE_LIMITS;
  if (w.scope === "GROUPS" && w.groupIds.length === 0) return { ok: false, error: "Pick at least one group" };
  if (w.scope === "DEVICES" && w.deviceIds.length === 0) return { ok: false, error: "Pick at least one device" };
  if (w.kind === "ONE_OFF") {
    if (!w.startsAt || !w.endsAt) return { ok: false, error: "A one-off window needs a start and an end" };
    const minutes = (w.endsAt.getTime() - w.startsAt.getTime()) / 60_000;
    if (minutes <= 0) return { ok: false, error: "The window must end after it starts" };
    if (w.endsAt.getTime() <= now.getTime()) return { ok: false, error: "The window has already ended" };
    if (minutes > L.maxOneOffMinutes) {
      return { ok: false, error: `A one-off window can last at most ${L.maxOneOffMinutes / 1440} days` };
    }
    return { ok: true };
  }
  if (!w.cron?.trim()) return { ok: false, error: "A recurring window needs a cron expression" };
  const d = w.durationMinutes;
  if (!d || !Number.isInteger(d) || d < L.minDurationMinutes || d > L.maxDurationMinutes) {
    return {
      ok: false,
      error: `Duration must be ${L.minDurationMinutes} to ${L.maxDurationMinutes} minutes`,
    };
  }
  if (w.until && w.until.getTime() <= now.getTime()) return { ok: false, error: "“Until” is in the past" };
  return { ok: true };
}

/** "2026-12-17 03:00 UTC", the format the dashboard uses for UTC times. */
export function formatUtc(d: Date): string {
  return `${d.toISOString().replace("T", " ").slice(0, 16)} UTC`;
}
