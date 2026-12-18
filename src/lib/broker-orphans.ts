/**
 * Which orphaned device credentials the worker may delete from the broker on
 * its own. Pure, so the guard rails are testable without a broker.
 *
 * An orphan is a `dev-*` dynsec client that no non-revoked AuthToken names:
 * a device that was deleted while the broker was unreachable, a restore from
 * backup, a manual SQL fix. It is a machine that can still connect after it
 * was removed, so it should go. But the same signal also appears when the
 * worker points at the wrong database, and deleting every credential on the
 * broker would take the whole fleet offline. So:
 *
 *  - a credential is only removed once it was an orphan in two consecutive
 *    sweeps (no race with an enrollment in flight, no single bad read);
 *  - nothing is removed when the database knows no credentials at all, or
 *    when the orphans are more than a quarter of the broker's device
 *    credentials (and more than a handful). Those cases are reported, and
 *    `pnpm dynsec:reconcile --fix` remains the deliberate way out.
 */
export const ORPHAN_SWEEP_MIN_REFUSE = 10;
export const ORPHAN_SWEEP_MAX_FRACTION = 0.25;

export type OrphanDecision =
  | { action: "none" }
  | { action: "wait"; pending: string[] }
  | { action: "remove"; remove: string[]; pending: string[] }
  | { action: "refuse"; reason: string; orphans: string[] };

export function decideOrphanRemoval(input: {
  /** Orphans found by this sweep. */
  orphans: string[];
  /** Orphans found by the previous sweep (empty after a restart). */
  previous: ReadonlySet<string>;
  /** Every `dev-*` client on the broker, orphan or not. */
  brokerDeviceClients: number;
  /** Non-revoked credentials the database knows. */
  knownCredentials: number;
}): OrphanDecision {
  const { orphans, previous, brokerDeviceClients, knownCredentials } = input;
  if (orphans.length === 0) return { action: "none" };

  if (knownCredentials === 0) {
    return {
      action: "refuse",
      reason: "the database knows no device credentials; is DATABASE_URL the right database?",
      orphans,
    };
  }
  if (
    orphans.length > ORPHAN_SWEEP_MIN_REFUSE &&
    orphans.length > brokerDeviceClients * ORPHAN_SWEEP_MAX_FRACTION
  ) {
    return {
      action: "refuse",
      reason: `${orphans.length} of ${brokerDeviceClients} device credentials on the broker are unknown to the database`,
      orphans,
    };
  }

  const remove = orphans.filter((name) => previous.has(name));
  const pending = orphans.filter((name) => !previous.has(name));
  if (remove.length === 0) return { action: "wait", pending };
  return { action: "remove", remove, pending };
}
