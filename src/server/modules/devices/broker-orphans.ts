import "server-only";
import { prisma } from "@/server/infrastructure/db/prisma";
import { logger } from "@/server/infrastructure/logger/logger";
import { assertDynsecOk, dynsec } from "@/server/infrastructure/mqtt/dynsec";
import { decideOrphanRemoval } from "@/lib/broker-orphans";

const log = logger.child({ module: "broker-orphans" });

/** Device credentials are named after the device id. */
export const DEVICE_CLIENT_PREFIX = "dev-";

interface ListResponse {
  command: string;
  error?: string;
  data?: { clients?: string[] };
}

/**
 * Device credentials on the broker that no non-revoked token names.
 *
 * The broker is listed BEFORE the database is read. A token's row is always
 * written before its broker credential is created, so any credential in the
 * broker's list already has its row by the time the database is read; the
 * opposite order could call a credential created in between an orphan.
 */
export async function findOrphanDeviceCredentials(): Promise<{
  orphans: string[];
  brokerDeviceClients: number;
  knownCredentials: number;
}> {
  const [res] = (await dynsec.send([{ command: "listClients", count: -1 }])) as ListResponse[];
  if (!res || res.error) throw new Error(`listClients failed: ${res?.error ?? "no response"}`);
  const deviceClients = (res.data?.clients ?? []).filter((c) => c.startsWith(DEVICE_CLIENT_PREFIX));

  const tokens = await prisma.authToken.findMany({
    where: { status: { not: "REVOKED" } },
    select: { mqttUsername: true },
  });
  const known = new Set(tokens.map((t) => t.mqttUsername));
  return {
    orphans: deviceClients.filter((c) => !known.has(c)),
    brokerDeviceClients: deviceClients.length,
    knownCredentials: known.size,
  };
}

export async function deleteBrokerCredential(username: string): Promise<void> {
  // deleteClient also ends a live session.
  assertDynsecOk(await dynsec.send([{ command: "deleteClient", username }]), {
    tolerate: ["not found"],
  });
}

let previous = new Set<string>();

/**
 * Worker timer: removes device credentials that outlived their device (a
 * delete whose broker call failed, a restore, a manual fix), within the guard
 * rails of `decideOrphanRemoval`.
 */
export async function sweepOrphanCredentials(
  deps: {
    find?: typeof findOrphanDeviceCredentials;
    remove?: (username: string) => Promise<void>;
  } = {},
): Promise<void> {
  const { find = findOrphanDeviceCredentials, remove = deleteBrokerCredential } = deps;
  const found = await find();
  const decision = decideOrphanRemoval({ ...found, previous });

  switch (decision.action) {
    case "none":
      previous = new Set();
      return;
    case "wait":
      previous = new Set(decision.pending);
      log.warn("device credentials on the broker with no device; removing on the next sweep if still orphaned", {
        count: decision.pending.length,
        clients: decision.pending.slice(0, 20),
      });
      return;
    case "refuse":
      // Not remembered: a refusal must not turn into a removal on the next
      // sweep just because the numbers moved.
      previous = new Set();
      log.error("orphaned device credentials NOT removed automatically; run `pnpm dynsec:reconcile`", {
        reason: decision.reason,
        count: decision.orphans.length,
        clients: decision.orphans.slice(0, 20),
      });
      return;
    case "remove": {
      const failed: string[] = [];
      for (const username of decision.remove) {
        try {
          await remove(username);
          log.warn("removed orphaned device credential from the broker", { client: username });
        } catch (err) {
          failed.push(username);
          log.error("could not remove orphaned device credential", { client: username, error: String(err) });
        }
      }
      // Failures stay eligible for the next sweep without waiting again.
      previous = new Set([...decision.pending, ...failed]);
      return;
    }
  }
}
