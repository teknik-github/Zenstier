"use client";

import { useEffect, useMemo, useRef, useState, useTransition } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useEventStream } from "@/components/realtime/event-stream";
import {
  refreshHostAccessAction,
  revokeKeyAction,
  setAccountLockAction,
} from "@/app/_actions/host-access";
import type { HostAccessFacts } from "@/lib/protocol";
import { AddKeyDialog, Check, OutcomeNotice, useAccessChange } from "./access-change";
import { principalLabel, sudoAccounts } from "./sudo";

export interface DeviceAccessProps {
  deviceId: string;
  deviceName: string;
  online: boolean;
  canManage: boolean;
  hostAccess: HostAccessFacts | null;
  collectedAt: string | null;
}

type Key = HostAccessFacts["keys"][number];

function when(iso: string): string {
  return new Date(iso).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
}

function shortFp(fp: string) {
  return fp.length > 26 ? `${fp.slice(0, 26)}…` : fp;
}

/** sshd settings worth a warning, worst first. */
function sshdWarnings(s: NonNullable<HostAccessFacts["sshd"]>): { level: "bad" | "warn"; text: string }[] {
  const out: { level: "bad" | "warn"; text: string }[] = [];
  if (s.permit_empty_passwords === "yes") out.push({ level: "bad", text: "Accounts with an empty password can log in (PermitEmptyPasswords yes)" });
  if (s.permit_root_login === "yes") out.push({ level: "bad", text: "root can log in with a password (PermitRootLogin yes)" });
  if (s.password_authentication === "yes") out.push({ level: "warn", text: "Password logins are enabled (PasswordAuthentication yes)" });
  if (s.kbd_interactive_authentication === "yes" && s.password_authentication !== "yes") {
    out.push({ level: "warn", text: "Keyboard-interactive logins are enabled; with PAM this can still accept passwords" });
  }
  if (s.authorized_keys_command) out.push({ level: "warn", text: `More keys come from ${s.authorized_keys_command}; those are not listed here` });
  return out;
}

export function DeviceAccess({ deviceId, deviceName, online, canManage, hostAccess: ha, collectedAt }: DeviceAccessProps) {
  const router = useRouter();
  const { facts: liveFacts } = useEventStream();
  const [refreshing, startRefresh] = useTransition();
  const [refreshError, setRefreshError] = useState<string | null>(null);
  const [adding, setAdding] = useState<string | null>(null);
  const [showAll, setShowAll] = useState(false);
  const change = useAccessChange();

  // Reload when a newer collection lands, as the inventory tab does.
  const live = liveFacts[deviceId];
  const lastRefreshed = useRef<string | null>(null);
  useEffect(() => {
    if (!live) return;
    if (collectedAt && live.collectedAt <= collectedAt) return;
    if (lastRefreshed.current === live.collectedAt) return;
    lastRefreshed.current = live.collectedAt;
    router.refresh();
  }, [live, collectedAt, router]);

  const manage = canManage && online;

  const sudo = useMemo(() => (ha ? sudoAccounts(ha) : new Map()), [ha]);
  const keysByUser = useMemo(() => {
    const m = new Map<string, Key[]>();
    for (const k of ha?.keys ?? []) m.set(k.user, [...(m.get(k.user) ?? []), k]);
    return m;
  }, [ha]);

  if (!ha) {
    return (
      <div className="space-y-3 text-sm text-muted-foreground">
        <p>
          This device has not reported accounts, sudo rights or SSH keys. Agents from before host access
          support do not; update the agent, then refresh the inventory.
        </p>
        {canManage && (
          <Button size="sm" variant="outline" disabled={!online || refreshing} onClick={() => startRefresh(async () => {
            const r = await refreshHostAccessAction(deviceId);
            setRefreshError(r.ok ? null : (r.error ?? "Refresh failed"));
          })}>
            {refreshing ? "Asking…" : "Refresh inventory"}
          </Button>
        )}
        {refreshError && <p role="alert" className="text-destructive">{refreshError}</p>}
      </div>
    );
  }

  const interesting = ha.users.filter((u) => u.login || u.uid === 0 || keysByUser.has(u.name) || sudo.has(u.name));
  const users = showAll ? ha.users : interesting;
  const loginNames = ha.users.filter((u) => u.login).map((u) => u.name);
  const warnings = ha.sshd?.installed ? sshdWarnings(ha.sshd) : [];
  const errors = Object.entries(ha.errors ?? {});

  const revoke = (k: Key) =>
    change.run(`Removing key ${shortFp(k.fingerprint)} from ${k.user} on ${deviceName}`, (confirm) =>
      revokeKeyAction({ fingerprint: k.fingerprint, deviceIds: [deviceId], users: [k.user], confirm }),
    );
  const lock = (user: string, locked: boolean) =>
    change.run(`${locked ? "Locking" : "Unlocking"} ${user} on ${deviceName}`, () =>
      setAccountLockAction({ deviceIds: [deviceId], user, lock: locked }),
    );

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-center justify-between gap-2 text-sm text-muted-foreground">
        <span>
          {collectedAt ? `As of ${when(collectedAt)}. Refreshed after every change and every 6 hours.` : "No inventory collected yet."}
          {!online && " The device is offline, so changes are disabled."}
        </span>
        <div className="flex gap-2">
          {canManage && (
            <Button size="sm" disabled={!manage} onClick={() => setAdding("")}>
              Add SSH key
            </Button>
          )}
          {canManage && (
            <Button
              size="sm"
              variant="outline"
              disabled={!online || refreshing}
              onClick={() =>
                startRefresh(async () => {
                  const r = await refreshHostAccessAction(deviceId);
                  setRefreshError(r.ok ? null : (r.error ?? "Refresh failed"));
                })
              }
            >
              {refreshing ? "Asking…" : "Refresh"}
            </Button>
          )}
        </div>
      </div>
      {refreshError && (
        <p role="alert" className="text-sm text-destructive">
          {refreshError}
        </p>
      )}
      <OutcomeNotice outcome={change.outcome} />
      {change.dialog}
      {adding !== null && (
        <AddKeyDialog
          devices={[{ deviceId, name: deviceName, online }]}
          users={loginNames}
          defaultUser={adding}
          onClose={() => setAdding(null)}
        />
      )}

      {errors.length > 0 && (
        <div className="rounded-md border border-amber-500/40 bg-amber-500/5 p-3 text-sm">
          <p className="font-medium">Some parts could not be read, so they are shown as unknown rather than empty:</p>
          <ul className="mt-1 list-disc pl-5 text-xs text-muted-foreground">
            {errors.map(([part, msg]) => (
              <li key={part}>
                <span className="font-mono">{part}</span>: {msg}
              </li>
            ))}
          </ul>
        </div>
      )}

      <section className="space-y-2">
        <h3 className="text-sm font-medium">SSH server</h3>
        {!ha.sshd ? (
          <p className="text-sm text-muted-foreground">Not reported.</p>
        ) : !ha.sshd.installed ? (
          <p className="text-sm text-muted-foreground">sshd is not installed.</p>
        ) : (
          <>
            {warnings.map((w) => (
              <p key={w.text} className={`text-sm ${w.level === "bad" ? "text-destructive" : "text-amber-600 dark:text-amber-400"}`}>
                {w.text}
              </p>
            ))}
            <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-sm sm:grid-cols-3 lg:grid-cols-4">
              {[
                ["Root login", ha.sshd.permit_root_login],
                ["Password logins", ha.sshd.password_authentication],
                ["Key logins", ha.sshd.pubkey_authentication],
                ["Keyboard-interactive", ha.sshd.kbd_interactive_authentication],
                ["Ports", ha.sshd.ports.join(", ")],
                ["Keys files", ha.sshd.authorized_keys_file?.join(" ")],
                ["Allowed users", ha.sshd.allow_users.join(" ")],
                ["Allowed groups", ha.sshd.allow_groups.join(" ")],
              ].map(([label, value]) => (
                <div key={label}>
                  <dt className="text-xs text-muted-foreground">{label}</dt>
                  <dd className="truncate font-mono text-xs">{value || "—"}</dd>
                </div>
              ))}
            </dl>
            <p className="text-xs text-muted-foreground">
              From {ha.sshd.source === "sshd -T" ? "sshd -T" : "sshd_config (sshd -T was not available)"}; Match blocks are not applied.
              {ha.sshd.error ? ` ${ha.sshd.error}` : ""}
            </p>
          </>
        )}
      </section>

      <section className="space-y-2">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-medium">
            Accounts{" "}
            <span className="font-normal text-muted-foreground">
              ({interesting.length} that can log in, hold keys or sudo · {ha.users_total} in /etc/passwd)
            </span>
          </h3>
          <Check checked={showAll} onChange={setShowAll}>
            Show system accounts
          </Check>
        </div>
        {!ha.shadow_readable && (
          <p className="text-xs text-muted-foreground">/etc/shadow could not be read, so password and expiry state is unknown.</p>
        )}
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Account</TableHead>
              <TableHead>uid</TableHead>
              <TableHead>Shell</TableHead>
              <TableHead>Password</TableHead>
              <TableHead>sudo</TableHead>
              <TableHead>Keys</TableHead>
              {canManage && <TableHead />}
            </TableRow>
          </TableHeader>
          <TableBody>
            {users.map((u) => {
              const s = sudo.get(u.name);
              const locked = u.password === "locked" || u.expired;
              return (
                <TableRow key={u.name}>
                  <TableCell className="font-mono text-xs">
                    {u.name}
                    {u.uid === 0 && u.name !== "root" && <Badge variant="destructive" className="ml-2">uid 0</Badge>}
                  </TableCell>
                  <TableCell className="text-xs tabular-nums">{u.uid}</TableCell>
                  <TableCell className="font-mono text-xs">
                    {u.shell || "/bin/sh"}
                    {!u.login && <span className="ml-1 text-muted-foreground">(no login)</span>}
                  </TableCell>
                  <TableCell className="text-xs">
                    {u.password === "empty" && u.login ? (
                      <Badge variant="destructive">empty</Badge>
                    ) : (
                      (u.password ?? "unknown")
                    )}
                    {u.expired && <Badge variant="outline" className="ml-1">expired</Badge>}
                  </TableCell>
                  <TableCell className="text-xs">
                    {s ? (
                      <span>
                        yes{s.via ? ` via ${s.via}` : ""}
                        {s.nopasswd && <Badge variant="outline" className="ml-1">NOPASSWD</Badge>}
                      </span>
                    ) : (
                      "—"
                    )}
                  </TableCell>
                  <TableCell className="text-xs tabular-nums">
                    {u.keys_error ? (
                      <span className="text-amber-600 dark:text-amber-400" title={u.keys_error}>
                        unreadable
                      </span>
                    ) : (
                      (keysByUser.get(u.name)?.length ?? 0)
                    )}
                  </TableCell>
                  {canManage && (
                    <TableCell className="text-right">
                      {u.login && (
                        <Button size="xs" variant="ghost" disabled={!manage || change.pending} onClick={() => setAdding(u.name)}>
                          Add key
                        </Button>
                      )}
                      {u.uid !== 0 && (u.login || locked) && (
                        <Button size="xs" variant="ghost" disabled={!manage || change.pending} onClick={() => lock(u.name, !locked)}>
                          {locked ? "Unlock" : "Lock"}
                        </Button>
                      )}
                    </TableCell>
                  )}
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
        {ha.users_truncated && <p className="text-xs text-muted-foreground">The agent left out some system accounts to fit its message size.</p>}
        {canManage && (
          <p className="text-xs text-muted-foreground">
            Lock disables the password and expires the account, so key logins are refused as well. Accounts with uid 0 cannot be locked from here.
          </p>
        )}
      </section>

      <section className="space-y-2">
        <h3 className="text-sm font-medium">sudo</h3>
        {!ha.sudo ? (
          <p className="text-sm text-muted-foreground">No /etc/sudoers on this host.</p>
        ) : (
          <>
            <div className="flex flex-wrap gap-2">
              {ha.sudo.principals.length === 0 && <span className="text-sm text-muted-foreground">Nobody is granted sudo.</span>}
              {ha.sudo.principals.map((p) => {
                const group = p.kind === "group" ? ha.groups.find((g) => g.name === p.name) : undefined;
                return (
                  <Badge key={`${p.kind}:${p.name}`} variant={p.kind === "all" ? "destructive" : "outline"} className="font-mono">
                    {principalLabel(p)}
                    {p.all_commands ? " · ALL" : ""}
                    {p.nopasswd ? " · NOPASSWD" : ""}
                    {group ? ` (${group.members.join(", ") || "no members"})` : ""}
                  </Badge>
                );
              })}
            </div>
            <details className="text-sm">
              <summary className="cursor-pointer text-muted-foreground">
                {ha.sudo.rules.length} rule{ha.sudo.rules.length === 1 ? "" : "s"} from {ha.sudo.files.length} file
                {ha.sudo.files.length === 1 ? "" : "s"}
                {ha.sudo.rules_truncated ? " (truncated)" : ""}
              </summary>
              <Table>
                <TableBody>
                  {ha.sudo.rules.map((r) => (
                    <TableRow key={`${r.file}:${r.line}`}>
                      <TableCell className="w-48 font-mono text-xs text-muted-foreground">
                        {r.file}:{r.line}
                      </TableCell>
                      <TableCell className="font-mono text-xs whitespace-pre-wrap">{r.text}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </details>
          </>
        )}
      </section>

      <section className="space-y-2">
        <h3 className="text-sm font-medium">
          SSH authorized keys <span className="font-normal text-muted-foreground">({ha.keys.length})</span>
        </h3>
        {ha.keys_truncated && <p className="text-xs text-amber-600 dark:text-amber-400">The agent truncated the key list to fit its message size.</p>}
        {ha.keys.length === 0 ? (
          <p className="text-sm text-muted-foreground">No authorized keys found.</p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Account</TableHead>
                <TableHead>Key</TableHead>
                <TableHead>Comment</TableHead>
                <TableHead>Options</TableHead>
                <TableHead>File</TableHead>
                {canManage && <TableHead />}
              </TableRow>
            </TableHeader>
            <TableBody>
              {[...keysByUser.entries()].flatMap(([user, keys]) =>
                keys.map((k) => (
                  <TableRow key={`${k.file}:${k.line}`}>
                    <TableCell className="font-mono text-xs">
                      {user}
                      {(user === "root" || ha.users.find((u) => u.name === user)?.uid === 0) && (
                        <Badge variant="destructive" className="ml-2">root</Badge>
                      )}
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      <Link href={`/dashboard/ssh-keys?q=${encodeURIComponent(k.fingerprint)}`} className="hover:underline" title={k.fingerprint}>
                        {shortFp(k.fingerprint)}
                      </Link>
                      <span className="ml-1 text-muted-foreground">{k.type}</span>
                    </TableCell>
                    <TableCell className="max-w-48 truncate text-xs" title={k.comment}>
                      {k.comment || "—"}
                    </TableCell>
                    <TableCell className="max-w-48 truncate font-mono text-xs" title={k.options.join(",")}>
                      {k.options.join(",") || "—"}
                    </TableCell>
                    <TableCell className="font-mono text-xs text-muted-foreground">
                      {k.file}:{k.line}
                    </TableCell>
                    {canManage && (
                      <TableCell className="text-right">
                        <Button size="xs" variant="ghost" disabled={!manage || change.pending} onClick={() => revoke(k)}>
                          Revoke
                        </Button>
                      </TableCell>
                    )}
                  </TableRow>
                )),
              )}
            </TableBody>
          </Table>
        )}
      </section>
    </div>
  );
}
