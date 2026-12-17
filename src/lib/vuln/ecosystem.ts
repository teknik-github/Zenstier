/**
 * Maps a device's OS (os-release ID and VERSION_ID, as the agent reports them)
 * to the OSV ecosystem its distribution publishes advisories under, and its
 * inventory to the (name, version) pairs those advisories are keyed on.
 *
 * Pure and import-free so it can be unit-tested with
 * `node --experimental-strip-types` (ecosystem.test.mjs).
 *
 * Ecosystem names follow OSV's own (checked against api.osv.dev):
 * "Ubuntu:22.04:LTS", "Ubuntu:24.10", "Debian:12", "AlmaLinux:9",
 * "Rocky Linux:9", "Alpine:v3.18".
 */

export type PackageKind = "deb" | "rpm" | "apk";

export type EcosystemResult =
  | { ok: true; ecosystem: string; kind: PackageKind }
  | { ok: false; reason: string };

/** The package manager each kind's inventory comes from (agent facts). */
const MANAGER_FOR: Record<PackageKind, string> = { deb: "dpkg", rpm: "rpm", apk: "apk" };

/**
 * The OSV ecosystem for an OS, or why it is not supported. An unsupported OS
 * is a normal outcome (the scan records it), never an error.
 */
export function osvEcosystem(
  osName: string | null | undefined,
  osVersion: string | null | undefined,
  packageManager?: string | null,
): EcosystemResult {
  const id = (osName ?? "").trim().toLowerCase();
  const version = (osVersion ?? "").trim();
  if (!id) return { ok: false, reason: "operating system unknown" };
  const result = ecosystemFor(id, version);
  if (!result.ok) return result;
  if (packageManager && packageManager !== MANAGER_FOR[result.kind]) {
    return { ok: false, reason: `unexpected package manager ${packageManager} for ${id}` };
  }
  return result;
}

function ecosystemFor(id: string, version: string): EcosystemResult {
  switch (id) {
    case "ubuntu": {
      const m = /^(\d{2})\.(\d{2})$/.exec(version);
      if (!m) return { ok: false, reason: `Ubuntu version "${version}" not recognised` };
      // LTS releases are the April releases of even years.
      const lts = m[2] === "04" && Number(m[1]) % 2 === 0;
      return { ok: true, ecosystem: `Ubuntu:${version}${lts ? ":LTS" : ""}`, kind: "deb" };
    }
    case "debian": {
      // Testing and unstable have no VERSION_ID, and no OSV release.
      const m = /^(\d+)/.exec(version);
      if (!m) return { ok: false, reason: "Debian testing/unstable has no advisory feed" };
      return { ok: true, ecosystem: `Debian:${m[1]}`, kind: "deb" };
    }
    case "almalinux": {
      const m = /^(\d+)/.exec(version);
      if (!m) return { ok: false, reason: `AlmaLinux version "${version}" not recognised` };
      return { ok: true, ecosystem: `AlmaLinux:${m[1]}`, kind: "rpm" };
    }
    case "rocky": {
      const m = /^(\d+)/.exec(version);
      if (!m) return { ok: false, reason: `Rocky Linux version "${version}" not recognised` };
      return { ok: true, ecosystem: `Rocky Linux:${m[1]}`, kind: "rpm" };
    }
    case "alpine": {
      const m = /^(\d+)\.(\d+)/.exec(version);
      if (!m) return { ok: false, reason: `Alpine version "${version}" not recognised` };
      return { ok: true, ecosystem: `Alpine:v${m[1]}.${m[2]}`, kind: "apk" };
    }
    default:
      return { ok: false, reason: `no advisory feed for ${id}` };
  }
}

/** One inventory entry as stored in DeviceFacts.packages. */
export interface InventoryPackage {
  name: string;
  version: string;
  source?: string;
  source_version?: string;
}

/** What is sent to OSV for one package, and the binaries it covers. */
export interface QueryKey {
  name: string;
  version: string;
  /** Installed binary packages this key stands for, sorted. */
  binaries: string[];
}

/**
 * Deduplicated (name, version) pairs to query, keyed the way the ecosystem's
 * advisories are:
 *  - deb: the source package and source version (advisories name sources;
 *    one source builds many binaries, so this also cuts the query count);
 *  - rpm: the binary name with its epoch-qualified version (AlmaLinux and
 *    Rocky list every binary package, and comparison needs the epoch);
 *  - apk: the origin package with the installed version.
 */
export function queryKeys(kind: PackageKind, packages: readonly InventoryPackage[]): QueryKey[] {
  const keys = new Map<string, QueryKey>();
  for (const p of packages) {
    if (!p?.name || !p.version) continue;
    let name: string;
    let version: string;
    switch (kind) {
      case "deb":
        name = p.source || p.name;
        version = p.source_version || p.version;
        break;
      case "rpm":
        name = p.name;
        version = p.source_version || p.version;
        break;
      case "apk":
        name = p.source || p.name;
        version = p.version;
        break;
    }
    const id = `${name}\u0000${version}`;
    const key = keys.get(id) ?? { name, version, binaries: [] };
    if (!key.binaries.includes(p.name)) key.binaries.push(p.name);
    keys.set(id, key);
  }
  return [...keys.values()]
    .map((k) => ({ ...k, binaries: k.binaries.sort() }))
    .sort((a, b) => (a.name === b.name ? cmpStr(a.version, b.version) : cmpStr(a.name, b.name)));
}

function cmpStr(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Whether a stored inventory is only part of the host's: the agent cut the
 * package list to fit the broker's message limit. `truncated` alone is not
 * enough, since the agent trims services before packages.
 */
export function isPartialInventory(facts: { packagesTotal: number; packages: readonly unknown[] }): boolean {
  return facts.packages.length < facts.packagesTotal;
}
