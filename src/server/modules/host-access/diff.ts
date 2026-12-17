/**
 * What changed between two host access reports of one device: keys added to
 * or removed from an account, sudo gained or lost, accounts created or
 * deleted. A pure function with no value imports, so it runs under plain
 * Node for its tests (diff.test.mjs); host-access-record.ts audits the result
 * and fires the event alerts.
 *
 * "Could not read" must never look like "removed" followed by "added" on the
 * next report, so a part is only compared when both reports read it in full:
 * passwd for accounts, each account's keys files (and no key truncation) for
 * keys, sudoers (and /etc/group for members of sudo groups) for sudo. The
 * first report of a device is the baseline and yields nothing.
 */
import type { HostAccessFacts } from "@/lib/protocol";

export type HostAccessEvent =
  | {
      kind: "key_added" | "key_removed";
      user: string;
      fingerprint: string;
      keyType: string;
      comment: string;
      file: string;
      options: string[];
    }
  | {
      kind: "sudo_granted" | "sudo_revoked";
      /** "alice", "%admins", "#1005", "+netops", "%:Domain Admins" or "ALL". */
      principal: string;
      /** The sudoers group a user gets it through, e.g. "%sudo". */
      via?: string;
      nopasswd: boolean;
      allCommands: boolean;
    }
  | {
      kind: "user_added" | "user_removed";
      user: string;
      uid: number;
      login: boolean;
      shell: string;
    };

/** More than this in one report is summarised by the caller. */
export const MAX_EVENTS = 50;

type Principal = NonNullable<HostAccessFacts["sudo"]>["principals"][number];

export function principalLabel(p: Pick<Principal, "kind" | "name">): string {
  switch (p.kind) {
    case "group":
      return `%${p.name}`;
    case "nonunix_group":
      return `%:${p.name}`;
    case "uid":
      return `#${p.name}`;
    case "netgroup":
      return `+${p.name}`;
    case "all":
      return "ALL";
    default:
      return p.name;
  }
}

function usersReadable(h: HostAccessFacts): boolean {
  return !h.errors?.passwd && !h.users_truncated;
}

function keysReadable(h: HostAccessFacts, user: string): boolean {
  if (h.keys_truncated) return false;
  return !h.users.find((u) => u.name === user)?.keys_error;
}

function sudoReadable(h: HostAccessFacts): boolean {
  return !h.errors?.sudoers;
}

interface SudoGrant {
  via?: string;
  nopasswd: boolean;
  allCommands: boolean;
}

/**
 * Accounts that can use sudo, by name: user principals, plus the members of
 * group principals when /etc/group was read. uid principals resolve to the
 * account with that uid.
 */
export function effectiveSudoUsers(h: HostAccessFacts): Map<string, SudoGrant> {
  const out = new Map<string, SudoGrant>();
  const add = (name: string, g: SudoGrant) => {
    const cur = out.get(name);
    if (!cur) out.set(name, g);
    else out.set(name, { via: cur.via && g.via ? cur.via : undefined, nopasswd: cur.nopasswd || g.nopasswd, allCommands: cur.allCommands || g.allCommands });
  };
  const groupsOk = !h.errors?.group;
  for (const p of h.sudo?.principals ?? []) {
    const g = { nopasswd: p.nopasswd ?? false, allCommands: p.all_commands ?? false };
    if (p.kind === "user") add(p.name, g);
    else if (p.kind === "uid") {
      const u = h.users.find((x) => String(x.uid) === p.name);
      if (u) add(u.name, g);
    } else if (p.kind === "group" && groupsOk) {
      const group = p.name.startsWith("#")
        ? h.groups.find((x) => String(x.gid) === p.name.slice(1))
        : h.groups.find((x) => x.name === p.name);
      for (const m of group?.members ?? []) add(m, { ...g, via: principalLabel(p) });
    }
  }
  return out;
}

function keyId(k: { user: string; fingerprint: string }) {
  return `${k.user}\u0000${k.fingerprint}`;
}

export function diffHostAccess(prev: HostAccessFacts | null, next: HostAccessFacts): HostAccessEvent[] {
  if (!prev) return [];
  const events: HostAccessEvent[] = [];

  // Accounts.
  if (usersReadable(prev) && usersReadable(next)) {
    const before = new Map(prev.users.map((u) => [u.name, u]));
    const after = new Map(next.users.map((u) => [u.name, u]));
    for (const [name, u] of after) {
      if (!before.has(name)) events.push({ kind: "user_added", user: name, uid: u.uid, login: u.login, shell: u.shell ?? "" });
    }
    for (const [name, u] of before) {
      if (!after.has(name)) events.push({ kind: "user_removed", user: name, uid: u.uid, login: u.login, shell: u.shell ?? "" });
    }
  }

  // Keys, per account and fingerprint: moving a key between an account's
  // files is not a change of access.
  const prevKeys = new Map(prev.keys.map((k) => [keyId(k), k]));
  const nextKeys = new Map(next.keys.map((k) => [keyId(k), k]));
  const comparable = (user: string) => keysReadable(prev, user) && keysReadable(next, user);
  for (const [id, k] of nextKeys) {
    if (prevKeys.has(id) || !comparable(k.user)) continue;
    events.push({
      kind: "key_added",
      user: k.user,
      fingerprint: k.fingerprint,
      keyType: k.type,
      comment: k.comment ?? "",
      file: k.file,
      options: k.options,
    });
  }
  for (const [id, k] of prevKeys) {
    if (nextKeys.has(id) || !comparable(k.user)) continue;
    events.push({
      kind: "key_removed",
      user: k.user,
      fingerprint: k.fingerprint,
      keyType: k.type,
      comment: k.comment ?? "",
      file: k.file,
      options: k.options,
    });
  }

  // Sudo: principals that are not plain accounts (groups, ALL, …) by
  // themselves, and accounts by name however they get it.
  if (sudoReadable(prev) && sudoReadable(next)) {
    const groupsComparable = !prev.errors?.group && !next.errors?.group;
    const other = (h: HostAccessFacts) =>
      new Map(
        (h.sudo?.principals ?? [])
          .filter((p) => p.kind !== "user" && p.kind !== "uid")
          .map((p) => [principalLabel(p), p] as const),
      );
    const before = other(prev);
    const after = other(next);
    for (const [label, p] of after) {
      if (!before.has(label)) {
        events.push({ kind: "sudo_granted", principal: label, nopasswd: p.nopasswd ?? false, allCommands: p.all_commands ?? false });
      }
    }
    for (const [label, p] of before) {
      if (!after.has(label)) {
        events.push({ kind: "sudo_revoked", principal: label, nopasswd: p.nopasswd ?? false, allCommands: p.all_commands ?? false });
      }
    }
    // Without both group files, compare direct grants only, so a group file
    // that could not be read does not look like every member losing sudo.
    const users = (h: HostAccessFacts) => {
      const all = effectiveSudoUsers(h);
      if (groupsComparable) return all;
      return new Map([...all].filter(([, g]) => !g.via));
    };
    const ub = users(prev);
    const ua = users(next);
    for (const [name, g] of ua) {
      if (!ub.has(name)) events.push({ kind: "sudo_granted", principal: name, via: g.via, nopasswd: g.nopasswd, allCommands: g.allCommands });
    }
    for (const [name, g] of ub) {
      if (!ua.has(name)) events.push({ kind: "sudo_revoked", principal: name, via: g.via, nopasswd: g.nopasswd, allCommands: g.allCommands });
    }
  }

  return events;
}

/** Whether an added account is worth an alert: it can log in, or it is uid 0. */
export function userAlertWorthy(e: { login: boolean; uid: number }): boolean {
  return e.login || e.uid === 0;
}
