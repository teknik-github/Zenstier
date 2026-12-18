/**
 * Install commands for patch runs.
 *
 * Every script here is a constant chosen by (package manager, scope). Nothing
 * a user typed is ever interpolated, so the device:patch permission grants
 * exactly these scripts and no shell. The one exception, named package
 * upgrades for vulnerability findings, takes names from the device's own
 * inventory and only after they pass a strict pattern (see below).
 *
 * The package manager is the one the agent reported in its inventory
 * (`dpkg`, `rpm` or `apk`). `rpm` covers dnf, yum and zypper, which the script
 * picks between on the host.
 */

export const PATCH_SCOPES = ["security", "all"] as const;
export type PatchScope = (typeof PATCH_SCOPES)[number];

export function isPatchScope(value: unknown): value is PatchScope {
  return value === "security" || value === "all";
}

/** Patching is slow: package downloads, postinst scripts, initramfs rebuilds. */
export const PATCH_TIMEOUT_MS = 30 * 60_000;

export const PATCH_SCOPE_LABELS: Record<PatchScope, string> = {
  security: "Install security updates",
  all: "Install all updates",
};

// Keep the existing config file on a conflict rather than prompting (there is
// no stdin) or overwriting local changes. --no-remove aborts instead of
// removing anything to satisfy dependencies. The lock timeout waits out an
// unattended-upgrades run instead of failing at once.
const APT_OPTS =
  "-y -q --no-remove -o DPkg::Lock::Timeout=300 " +
  "-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold";

// apt-get update takes the lists lock without waiting (DPkg::Lock::Timeout
// only covers dpkg's lock), so a second run started while another apt is busy
// failed at once. Retry while the lock is held; any other failure is final.
const APT_UPDATE = `i=0
until out=$(apt-get update -q 2>&1); do
  case "$out" in
    *"Could not get lock"*|*"Unable to lock"*) ;;
    *) printf '%s\\n' "$out" >&2; exit 100 ;;
  esac
  i=$((i + 1))
  if [ "$i" -ge 60 ]; then printf '%s\\n' "$out" >&2; exit 100; fi
  echo "Waiting for another package manager run to finish..."
  sleep 5
done
printf '%s\\n' "$out"`;

const APT_SECURITY = `# Zenstier patch run: security updates (apt)
set -eu
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
${APT_UPDATE}
# Packages whose candidate comes from a -security pocket: the same rule the
# inventory uses to count security updates.
pkgs=$(apt list --upgradable 2>/dev/null | awk -F/ '$2 ~ /^[^ ]*-security/ { print $1 }')
if [ -z "$pkgs" ]; then
  echo "No security updates pending."
  exit 0
fi
echo "Installing:" $pkgs
apt-get install --only-upgrade ${APT_OPTS} $pkgs`;

const APT_ALL = `# Zenstier patch run: all updates (apt)
set -eu
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
${APT_UPDATE}
apt-get upgrade --with-new-pkgs ${APT_OPTS}`;

function zypper(args: string) {
  // 103: zypper updated itself and must run again. 102: done, but a reboot is
  // needed to finish, which is not a failure of the run.
  return `  rc=0
  zypper --non-interactive ${args} || rc=$?
  if [ "$rc" -eq 103 ]; then
    rc=0
    zypper --non-interactive ${args} || rc=$?
  fi
  if [ "$rc" -eq 102 ]; then
    echo "Updates installed. A reboot is required to finish."
    rc=0
  fi
  exit "$rc"`;
}

function rpm(scope: PatchScope, dnf: string, yum: string, zypperArgs: string) {
  return `# Zenstier patch run: ${scope === "security" ? "security updates" : "all updates"} (rpm)
set -eu
export LC_ALL=C
if command -v dnf >/dev/null 2>&1; then
  dnf -y ${dnf}
elif command -v yum >/dev/null 2>&1; then
  yum -y ${yum}
elif command -v zypper >/dev/null 2>&1; then
${zypper(zypperArgs)}
else
  echo "No supported package manager found (dnf, yum, zypper)." >&2
  exit 1
fi`;
}

const RPM_SECURITY = rpm(
  "security",
  "upgrade --security",
  "update --security",
  "patch --category security --auto-agree-with-licenses",
);

const RPM_ALL = rpm(
  "all",
  "upgrade",
  "update",
  "update --auto-agree-with-licenses",
);

const APK_ALL = `# Zenstier patch run: all updates (apk)
set -eu
apk upgrade --update-cache`;

export type PatchCommand =
  | { ok: true; command: string }
  | { ok: false; reason: string };

// ── Named package upgrades ───────────────────────────────────────────────────
//
// Upgrading the packages a vulnerability scan flagged is the one place a
// patch script carries names, and they come from the device's own inventory.
// Each must match this pattern (no shell metacharacters, no leading dash), is
// single-quoted anyway, and a name that fails it is refused, never escaped.
// The script still only ever upgrades already-installed packages.

const PACKAGE_NAME = /^[A-Za-z0-9][A-Za-z0-9+._~:@-]{0,127}$/;

/** Most names one upgrade command carries. */
export const MAX_UPGRADE_PACKAGES = 300;

export function isSafePackageName(name: string): boolean {
  return PACKAGE_NAME.test(name);
}

/**
 * The script that upgrades these installed packages, or why there is none.
 * Names are sorted, so devices with the same set share one batch.
 */
export function packageUpgradeCommandFor(
  packageManager: string | null | undefined,
  names: readonly string[],
): PatchCommand {
  const unique = [...new Set(names)].sort();
  if (unique.length === 0) return { ok: false, reason: "no packages to upgrade" };
  if (unique.length > MAX_UPGRADE_PACKAGES) {
    return { ok: false, reason: `more than ${MAX_UPGRADE_PACKAGES} packages; use Install all updates` };
  }
  const bad = unique.find((n) => !isSafePackageName(n));
  if (bad !== undefined) return { ok: false, reason: `unexpected package name ${JSON.stringify(bad.slice(0, 40))}` };
  const list = unique.map((n) => `'${n}'`).join(" ");
  switch (packageManager) {
    case "dpkg":
      return {
        ok: true,
        command: `# Zenstier patch run: upgrade packages with known vulnerabilities (apt)
set -eu
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
${APT_UPDATE}
apt-get install --only-upgrade ${APT_OPTS} ${list}`,
      };
    case "rpm":
      return {
        ok: true,
        command: `# Zenstier patch run: upgrade packages with known vulnerabilities (rpm)
set -eu
export LC_ALL=C
if command -v dnf >/dev/null 2>&1; then
  dnf -y upgrade ${list}
elif command -v yum >/dev/null 2>&1; then
  yum -y update ${list}
elif command -v zypper >/dev/null 2>&1; then
${zypper(`update --auto-agree-with-licenses ${list}`)}
else
  echo "No supported package manager found (dnf, yum, zypper)." >&2
  exit 1
fi`,
      };
    case "apk":
      return {
        ok: true,
        command: `# Zenstier patch run: upgrade packages with known vulnerabilities (apk)
set -eu
apk add --upgrade --update-cache ${list}`,
      };
    case null:
    case undefined:
    case "":
      return { ok: false, reason: "package manager unknown (no inventory yet)" };
    default:
      return { ok: false, reason: `unsupported package manager: ${packageManager}` };
  }
}

/**
 * The script for one package manager and scope, or why there is none. A
 * device without inventory has no known package manager and is skipped
 * rather than guessed at.
 */
export function patchCommandFor(
  packageManager: string | null | undefined,
  scope: PatchScope,
): PatchCommand {
  switch (packageManager) {
    case "dpkg":
      return { ok: true, command: scope === "security" ? APT_SECURITY : APT_ALL };
    case "rpm":
      return { ok: true, command: scope === "security" ? RPM_SECURITY : RPM_ALL };
    case "apk":
      return scope === "security"
        ? { ok: false, reason: "apk does not mark security updates; use Install all updates" }
        : { ok: true, command: APK_ALL };
    case null:
    case undefined:
    case "":
      return { ok: false, reason: "package manager unknown (no inventory yet)" };
    default:
      return { ok: false, reason: `unsupported package manager: ${packageManager}` };
  }
}
