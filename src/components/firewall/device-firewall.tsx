"use client";

import { useEffect, useMemo, useRef, useState, useTransition, type ReactNode } from "react";
import { useRouter } from "next/navigation";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useEventStream } from "@/components/realtime/event-stream";
import { ApprovalHeldNotice } from "@/components/approvals/approval-held-notice";
import {
  firewallChangeAction,
  refreshFirewallAction,
  type FirewallActionResult,
} from "@/app/_actions/firewall";
import {
  describeRuleSpec,
  firewallOpSchema,
  portSpecCovers,
} from "@/lib/firewall";
import type { Fail2banFacts, FirewallFacts } from "@/lib/protocol";

type Rule = FirewallFacts["rules"][number];

export interface DeviceFirewallProps {
  deviceId: string;
  deviceName: string;
  online: boolean;
  canManage: boolean;
  firewall: FirewallFacts | null;
  fail2ban: Fail2banFacts | null;
  /** The port sshd listens on, from the inventory's listeners; 22 if unknown. */
  sshPort: number;
  collectedAt: string | null;
}

// ── Helpers ──────────────────────────────────────────────────────────────────

function duration(seconds: number): string {
  if (seconds < 0) return "permanent";
  if (seconds % 86_400 === 0 && seconds >= 86_400) return `${seconds / 86_400} d`;
  if (seconds % 3_600 === 0 && seconds >= 3_600) return `${seconds / 3_600} h`;
  if (seconds % 60 === 0 && seconds >= 60) return `${seconds / 60} min`;
  return `${seconds} s`;
}

function when(iso: string): string {
  return new Date(iso).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
}

/** The rule as the delete schema wants it: optional fields as "". */
function ruleSpec(r: Rule) {
  return {
    action: r.action,
    direction: r.direction,
    log: r.log ?? "",
    proto: r.proto,
    port: r.port ?? "",
    from_port: r.from_port ?? "",
    app: r.app ?? "",
    from_app: r.from_app ?? "",
    from: r.from,
    to: r.to,
    interface: r.interface ?? "",
    interface_out: r.interface_out ?? "",
    v6: r.v6 ?? false,
  };
}

function ruleTarget(r: Rule): string {
  const port = r.app ? r.app : r.port ? (r.proto === "any" ? r.port : `${r.port}/${r.proto}`) : r.proto === "any" ? "any" : `all ${r.proto}`;
  return `${port}${r.to !== "any" ? ` to ${r.to}` : ""}${r.interface ? ` on ${r.interface}` : ""}`;
}

function sshRules(rules: Rule[], port: number): Rule[] {
  return rules.filter(
    (r) =>
      (r.action === "allow" || r.action === "limit") &&
      r.direction === "in" &&
      (r.proto === "tcp" || r.proto === "any") &&
      portSpecCovers(r.port ?? "", port),
  );
}

function Choice<T extends string>({
  value,
  items,
  onChange,
  label,
  className = "w-36",
  disabled,
}: {
  value: T;
  items: Record<T, string>;
  onChange: (v: T) => void;
  label: string;
  className?: string;
  disabled?: boolean;
}) {
  return (
    <Select value={value} items={items} onValueChange={(v) => v && onChange(v as T)} disabled={disabled}>
      <SelectTrigger className={className} size="sm" aria-label={label}>
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        {(Object.entries(items) as [T, string][]).map(([k, text]) => (
          <SelectItem key={k} value={k}>
            {text}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

function Field({ label, children, htmlFor }: { label: string; children: ReactNode; htmlFor?: string }) {
  return (
    <div className="space-y-1">
      <label htmlFor={htmlFor} className="block text-xs text-muted-foreground">
        {label}
      </label>
      {children}
    </div>
  );
}

function Check({
  checked,
  onChange,
  children,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  children: ReactNode;
}) {
  return (
    <label className="flex items-start gap-2 text-sm">
      <Checkbox checked={checked} onCheckedChange={(v) => onChange(v === true)} className="mt-0.5" />
      <span>{children}</span>
    </label>
  );
}

/** "Apply with automatic rollback" and its minutes. */
function RollbackOption({
  enabled,
  minutes,
  onEnabled,
  onMinutes,
  forced,
}: {
  enabled: boolean;
  minutes: string;
  onEnabled: (v: boolean) => void;
  onMinutes: (v: string) => void;
  forced?: boolean;
}) {
  return (
    <div className="flex flex-wrap items-center gap-2 text-sm">
      <Check checked={enabled || !!forced} onChange={(v) => !forced && onEnabled(v)}>
        Apply with automatic rollback after
      </Check>
      <Input
        type="number"
        min={1}
        max={60}
        value={minutes}
        onChange={(e) => onMinutes(e.target.value)}
        className="h-7 w-16"
        aria-label="Rollback after minutes"
        disabled={!enabled && !forced}
      />
      <span className="text-muted-foreground">min unless you keep the change</span>
    </div>
  );
}

// ── Change runner ────────────────────────────────────────────────────────────

interface Outcome {
  result: FirewallActionResult;
  what: string;
}

function useChange(deviceId: string) {
  const [pending, start] = useTransition();
  const [outcome, setOutcome] = useState<Outcome | null>(null);

  /** Validates in the browser first, for the message; the server validates again. */
  const run = (op: Record<string, unknown>, what: string, after?: () => void) => {
    const parsed = firewallOpSchema.safeParse(op);
    if (!parsed.success) {
      setOutcome({
        what,
        result: {
          ok: false,
          error: parsed.error.issues[0]?.message ?? "Invalid change",
          dispatched: [],
          skipped: [],
          approvals: [],
        },
      });
      return;
    }
    start(async () => {
      const result = await firewallChangeAction({ deviceIds: [deviceId] }, parsed.data);
      setOutcome({ result, what });
      if (result.ok) after?.();
    });
  };
  return { pending, outcome, run, clear: () => setOutcome(null) };
}

function OutcomeNotice({ outcome }: { outcome: Outcome | null }) {
  if (!outcome) return null;
  const { result, what } = outcome;
  if (!result.ok) {
    return (
      <p role="alert" className="text-sm text-destructive">
        {result.error ?? "The change could not be sent"}
      </p>
    );
  }
  return (
    <div className="space-y-2">
      {result.approvals.map((held) => (
        <ApprovalHeldNotice key={held.requestId} held={held} what={what} />
      ))}
      {result.dispatched.length > 0 && (
        <p role="status" className="text-sm text-muted-foreground">
          Sent: {result.description}. Output is in the command history; this tab
          refreshes when the device reports its new state.
          {result.rollbackId && " Keep the change once you have checked you can still reach the host."}
        </p>
      )}
      {result.skipped.map((s) => (
        <p key={s.deviceId} role="alert" className="text-sm text-destructive">
          Not sent: {s.reason}
        </p>
      ))}
    </div>
  );
}

// ── Main ─────────────────────────────────────────────────────────────────────

export function DeviceFirewall(props: DeviceFirewallProps) {
  const { deviceId, online, canManage, firewall, fail2ban, collectedAt } = props;
  const router = useRouter();
  const { facts: liveFacts } = useEventStream();
  const [refreshing, startRefresh] = useTransition();
  const [refreshError, setRefreshError] = useState<string | null>(null);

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

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-center justify-between gap-2 text-sm text-muted-foreground">
        <span>
          {collectedAt
            ? `State as of ${when(collectedAt)}. Refreshed after every change and every 6 hours.`
            : "No inventory collected yet."}
          {!online && " The device is offline, so changes are disabled."}
        </span>
        {canManage && (
          <Button
            size="sm"
            variant="outline"
            disabled={!online || refreshing}
            onClick={() =>
              startRefresh(async () => {
                const r = await refreshFirewallAction(deviceId);
                setRefreshError(r.ok ? null : (r.error ?? "Refresh failed"));
              })
            }
          >
            {refreshing ? "Asking…" : "Refresh state"}
          </Button>
        )}
      </div>
      {refreshError && (
        <p role="alert" className="text-sm text-destructive">
          {refreshError}
        </p>
      )}

      {firewall === null && fail2ban === null ? (
        <p className="text-sm text-muted-foreground">
          This device has not reported firewall state. Agents from before
          firewall support do not; update the agent, then refresh.
        </p>
      ) : (
        <>
          <PendingRollbacks deviceId={deviceId} firewall={firewall} manage={manage} />
          <UfwPanel {...props} manage={manage} />
          <Fail2banPanel {...props} manage={manage} />
        </>
      )}
    </div>
  );
}

// ── Pending rollbacks ────────────────────────────────────────────────────────

function useNow(intervalMs: number) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(t);
  }, [intervalMs]);
  return now;
}

function PendingRollbacks({
  deviceId,
  firewall,
  manage,
}: {
  deviceId: string;
  firewall: FirewallFacts | null;
  manage: boolean;
}) {
  const change = useChange(deviceId);
  const now = useNow(1000);
  const pending = firewall?.pending_rollbacks ?? [];
  if (pending.length === 0 && !change.outcome) return null;

  return (
    <section aria-label="Changes waiting to be kept" className="space-y-2">
      {pending.map((rb) => {
        const due = new Date(rb.due_at).getTime();
        const left = Math.round((due - now) / 1000);
        return (
          <div key={rb.id} className="rounded-lg border border-amber-500/50 bg-amber-500/5 p-3 text-sm">
            <p className="font-medium">
              {left > 0
                ? `Reverting in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")} unless kept`
                : "The automatic revert was due but has not been reported as done"}
            </p>
            <p className="text-muted-foreground">
              {rb.what || "A firewall change"} · rollback {rb.id} · due {when(rb.due_at)}
              {left <= 0 &&
                ". If the host rebooted, its timer was lost and the change stays in place; keeping it removes the backup."}
            </p>
            {manage && (
              <Button
                size="sm"
                className="mt-2"
                disabled={change.pending}
                onClick={() =>
                  change.run({ op: "ufw_keep", rollbackId: rb.id }, "Keeping the firewall change")
                }
              >
                {change.pending ? "Sending…" : "Keep changes"}
              </Button>
            )}
          </div>
        );
      })}
      <OutcomeNotice outcome={change.outcome} />
      {change.outcome?.result.approvals.length ? (
        <p className="text-xs text-destructive">
          Keeping a change also needs approval under this team&apos;s policy. If
          it is not approved in time, the change reverts, which is the safe outcome.
        </p>
      ) : null}
    </section>
  );
}

// ── ufw ──────────────────────────────────────────────────────────────────────

const POLICY_LABELS = { allow: "allow", deny: "deny", reject: "reject" } as const;

function UfwPanel({
  deviceId,
  firewall,
  sshPort,
  manage,
}: DeviceFirewallProps & { manage: boolean }) {
  const change = useChange(deviceId);
  const [dialog, setDialog] = useState<null | "enable" | "disable" | "defaults" | { delete: Rule }>(null);

  if (!firewall) return null;

  const heading = (
    <h3 className="text-base font-medium">
      Firewall (ufw){" "}
      {firewall.ufw_installed && (
        <Badge variant={firewall.status === "active" ? "default" : "outline"}>{firewall.status ?? "unknown"}</Badge>
      )}
    </h3>
  );

  if (!firewall.ufw_installed) {
    return (
      <section className="space-y-3">
        {heading}
        <p className="text-sm text-muted-foreground">
          ufw is not installed on this host.
          {firewall.other_firewall && ` The firewall is managed by ${firewall.other_firewall} (${firewall.other_detail}).`}
        </p>
        {manage && !firewall.other_firewall && (
          <InstallButton change={change} pkg="ufw" />
        )}
        <OutcomeNotice outcome={change.outcome} />
      </section>
    );
  }

  const otherManages = !!firewall.other_firewall && firewall.status !== "active";
  const active = firewall.status === "active";

  return (
    <section className="space-y-4">
      {heading}
      {firewall.error && <p className="text-sm text-destructive">Could not read everything: {firewall.error}</p>}

      {otherManages ? (
        <p className="rounded-lg border p-3 text-sm">
          Managed by another firewall: <strong>{firewall.other_firewall}</strong>
          {firewall.other_detail ? ` (${firewall.other_detail})` : ""}. Zenstier
          shows ufw&apos;s rules but does not offer to change them, since enabling
          ufw alongside it would conflict.
        </p>
      ) : (
        firewall.other_firewall && (
          <p className="text-sm text-amber-600 dark:text-amber-400">
            {firewall.other_firewall} is also active ({firewall.other_detail}); its rules apply as well as ufw&apos;s.
          </p>
        )
      )}

      <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-sm sm:grid-cols-4">
        {[
          ["Incoming", firewall.default_incoming],
          ["Outgoing", firewall.default_outgoing],
          ["Routed", firewall.default_routed],
          ["Logging", firewall.logging],
        ].map(([label, value]) => (
          <div key={label}>
            <dt className="text-xs text-muted-foreground">{label} default</dt>
            <dd className="font-mono text-xs">{value || "—"}</dd>
          </div>
        ))}
      </dl>

      {manage && !otherManages && (
        <div className="flex flex-wrap gap-2">
          {active ? (
            <Button size="sm" variant="outline" onClick={() => setDialog("disable")} disabled={change.pending}>
              Disable
            </Button>
          ) : (
            <Button size="sm" onClick={() => setDialog("enable")} disabled={change.pending}>
              Enable…
            </Button>
          )}
          <Button size="sm" variant="outline" onClick={() => setDialog("defaults")} disabled={change.pending}>
            Default policies…
          </Button>
          <Button
            size="sm"
            variant="outline"
            disabled={change.pending}
            onClick={() => change.run({ op: "ufw_reload" }, "Reloading ufw")}
          >
            Reload
          </Button>
        </div>
      )}
      <OutcomeNotice outcome={change.outcome} />

      <RulesTable
        rules={firewall.rules}
        truncated={!!firewall.rules_truncated}
        canDelete={manage && !otherManages}
        onDelete={(r) => setDialog({ delete: r })}
      />

      {manage && !otherManages && <AddRuleForm change={change} />}

      {dialog === "enable" && (
        <EnableDialog firewall={firewall} sshPort={sshPort} change={change} onClose={() => setDialog(null)} />
      )}
      {dialog === "disable" && (
        <SimpleDialog
          title="Disable ufw?"
          description="Every rule stops applying until ufw is enabled again. The rules are kept."
          confirm="Disable"
          rollback
          onConfirm={(rollbackMinutes) =>
            change.run({ op: "ufw_disable", rollbackMinutes }, "Disabling ufw", () => setDialog(null))
          }
          pending={change.pending}
          onClose={() => setDialog(null)}
        />
      )}
      {dialog === "defaults" && (
        <DefaultsDialog firewall={firewall} change={change} onClose={() => setDialog(null)} />
      )}
      {dialog && typeof dialog === "object" && (
        <SimpleDialog
          title={`Delete rule #${dialog.delete.number}?`}
          description={`ufw delete ${describeRuleSpec({ ...ruleSpec(dialog.delete), v6: false })}. The rule is matched by what it does, not by its number; a rule that applies to IPv4 and IPv6 is removed for both.`}
          confirm="Delete rule"
          rollback={dialog.delete.action !== "deny" && dialog.delete.action !== "reject"}
          defaultRollback={sshRules([dialog.delete], sshPort).length > 0}
          onConfirm={(rollbackMinutes) =>
            change.run(
              { op: "ufw_rule_delete", rule: ruleSpec(dialog.delete), rollbackMinutes },
              "Deleting the rule",
              () => setDialog(null),
            )
          }
          pending={change.pending}
          onClose={() => setDialog(null)}
        />
      )}
    </section>
  );
}

function RulesTable({
  rules,
  truncated,
  canDelete,
  onDelete,
}: {
  rules: Rule[];
  truncated: boolean;
  canDelete: boolean;
  onDelete: (r: Rule) => void;
}) {
  if (rules.length === 0) {
    return <p className="text-sm text-muted-foreground">No rules. Only the default policies apply.</p>;
  }
  return (
    <div className="space-y-1">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead className="w-10">#</TableHead>
            <TableHead>To</TableHead>
            <TableHead>Action</TableHead>
            <TableHead>From</TableHead>
            <TableHead>Comment</TableHead>
            {canDelete && <TableHead className="w-20" />}
          </TableRow>
        </TableHeader>
        <TableBody>
          {rules.map((r) => (
            <TableRow key={`${r.number}-${r.v6 ? 6 : 4}`}>
              <TableCell className="font-mono text-xs text-muted-foreground">{r.number}</TableCell>
              <TableCell className="font-mono text-xs">
                {ruleTarget(r)}
                {r.v6 && <span className="text-muted-foreground"> (v6)</span>}
              </TableCell>
              <TableCell className="text-xs">
                <span className={r.action === "allow" || r.action === "limit" ? "" : "text-destructive"}>
                  {r.action.toUpperCase()}
                </span>{" "}
                {r.direction === "fwd" ? "FWD" : r.direction.toUpperCase()}
                {r.log ? ` (${r.log})` : ""}
              </TableCell>
              <TableCell className="font-mono text-xs">
                {r.from === "any" ? "anywhere" : r.from}
                {r.from_port ? ` port ${r.from_port}` : ""}
                {r.from_app ? ` (${r.from_app})` : ""}
              </TableCell>
              <TableCell className="max-w-48 truncate text-xs text-muted-foreground">{r.comment}</TableCell>
              {canDelete && (
                <TableCell>
                  <Button size="xs" variant="ghost" onClick={() => onDelete(r)}>
                    Delete
                  </Button>
                </TableCell>
              )}
            </TableRow>
          ))}
        </TableBody>
      </Table>
      {truncated && <p className="text-xs text-muted-foreground">Only the first 500 rules are shown.</p>}
    </div>
  );
}

const ACTIONS = { allow: "Allow", deny: "Deny", reject: "Reject", limit: "Limit (rate)" } as const;
const PROTOS = { tcp: "TCP", udp: "UDP", any: "TCP and UDP" } as const;
const DIRECTIONS = { in: "Incoming", out: "Outgoing" } as const;
const TARGETS = { port: "Port", app: "App profile", all: "All ports" } as const;

function AddRuleForm({ change }: { change: ReturnType<typeof useChange> }) {
  const [action, setAction] = useState<keyof typeof ACTIONS>("allow");
  const [direction, setDirection] = useState<keyof typeof DIRECTIONS>("in");
  const [target, setTarget] = useState<keyof typeof TARGETS>("port");
  const [port, setPort] = useState("");
  const [proto, setProto] = useState<keyof typeof PROTOS>("tcp");
  const [app, setApp] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [comment, setComment] = useState("");
  const [prepend, setPrepend] = useState(false);
  const [rollback, setRollback] = useState(false);
  const [minutes, setMinutes] = useState("5");

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    change.run(
      {
        op: "ufw_rule_add",
        action,
        direction,
        port: target === "port" ? port.trim() : "",
        proto: target === "app" ? "any" : proto,
        app: target === "app" ? app.trim() : "",
        from: from.trim() || "any",
        to: to.trim() || "any",
        comment: comment.trim(),
        prepend,
        rollbackMinutes: rollback ? minutes : undefined,
      },
      "Adding the rule",
    );
  };

  return (
    <form onSubmit={submit} className="space-y-3 rounded-lg border p-3">
      <p className="text-sm font-medium">Add a rule</p>
      <div className="flex flex-wrap items-end gap-2">
        <Field label="Action">
          <Choice value={action} items={ACTIONS} onChange={setAction} label="Action" />
        </Field>
        <Field label="Direction">
          <Choice value={direction} items={DIRECTIONS} onChange={setDirection} label="Direction" />
        </Field>
        <Field label="What">
          <Choice value={target} items={TARGETS} onChange={setTarget} label="What" className="w-32" />
        </Field>
        {target === "port" && (
          <Field label="Port, range or list" htmlFor="fw-port">
            <Input id="fw-port" value={port} onChange={(e) => setPort(e.target.value)} placeholder="22, 8000:8100, 80,443" className="h-7 w-44 font-mono" />
          </Field>
        )}
        {target !== "app" && (
          <Field label="Protocol">
            <Choice value={proto} items={PROTOS} onChange={setProto} label="Protocol" />
          </Field>
        )}
        {target === "app" && (
          <Field label="ufw app profile" htmlFor="fw-app">
            <Input id="fw-app" value={app} onChange={(e) => setApp(e.target.value)} placeholder="OpenSSH" className="h-7 w-44" />
          </Field>
        )}
      </div>
      <div className="flex flex-wrap items-end gap-2">
        <Field label="From (IP or CIDR, empty for anywhere)" htmlFor="fw-from">
          <Input id="fw-from" value={from} onChange={(e) => setFrom(e.target.value)} placeholder="203.0.113.0/24" className="h-7 w-56 font-mono" />
        </Field>
        <Field label="To (optional)" htmlFor="fw-to">
          <Input id="fw-to" value={to} onChange={(e) => setTo(e.target.value)} placeholder="any" className="h-7 w-44 font-mono" />
        </Field>
        <Field label="Comment" htmlFor="fw-comment">
          <Input id="fw-comment" value={comment} onChange={(e) => setComment(e.target.value)} maxLength={64} placeholder="office VPN" className="h-7 w-48" />
        </Field>
      </div>
      <Check checked={prepend} onChange={setPrepend}>
        Put it first, so it wins over broader rules (ufw uses the first match)
      </Check>
      <RollbackOption enabled={rollback} minutes={minutes} onEnabled={setRollback} onMinutes={setMinutes} />
      <Button type="submit" size="sm" disabled={change.pending}>
        {change.pending ? "Sending…" : "Add rule"}
      </Button>
    </form>
  );
}

function SimpleDialog({
  title,
  description,
  confirm,
  rollback,
  defaultRollback = false,
  onConfirm,
  onClose,
  pending,
}: {
  title: string;
  description: string;
  confirm: string;
  rollback?: boolean;
  defaultRollback?: boolean;
  onConfirm: (rollbackMinutes: string | undefined) => void;
  onClose: () => void;
  pending: boolean;
}) {
  const [useRollback, setUseRollback] = useState(defaultRollback);
  const [minutes, setMinutes] = useState("5");
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        {rollback && (
          <RollbackOption enabled={useRollback} minutes={minutes} onEnabled={setUseRollback} onMinutes={setMinutes} />
        )}
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={pending}>
            Cancel
          </Button>
          <Button onClick={() => onConfirm(rollback && useRollback ? minutes : undefined)} disabled={pending}>
            {pending ? "Sending…" : confirm}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function EnableDialog({
  firewall,
  sshPort: detectedPort,
  change,
  onClose,
}: {
  firewall: FirewallFacts;
  sshPort: number;
  change: ReturnType<typeof useChange>;
  onClose: () => void;
}) {
  const [port, setPort] = useState(String(detectedPort));
  const [sshFrom, setSshFrom] = useState("");
  const [force, setForce] = useState(false);
  const [rollback, setRollback] = useState(true);
  const [minutes, setMinutes] = useState("5");

  const portNumber = Number(port);
  const existing = useMemo(
    () => (Number.isInteger(portNumber) ? sshRules(firewall.rules, portNumber) : []),
    [firewall.rules, portNumber],
  );
  const covered = existing.length > 0 || sshFrom.trim() !== "";
  const incoming = firewall.default_incoming ?? "deny";

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Enable ufw</DialogTitle>
          <DialogDescription>
            Once enabled, incoming traffic is handled by the default policy
            ({incoming}) and the rules. The agent connects out to Zenstier, so it
            stays reachable while outgoing traffic is allowed
            ({firewall.default_outgoing ?? "allow"}).
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <Field label="SSH port (detected from listening sockets)" htmlFor="fw-ssh-port">
            <Input id="fw-ssh-port" type="number" min={1} max={65535} value={port} onChange={(e) => setPort(e.target.value)} className="h-7 w-24" />
          </Field>
          {existing.length > 0 ? (
            <p className="text-sm text-emerald-700 dark:text-emerald-400">
              SSH is allowed by rule{existing.length === 1 ? "" : "s"}{" "}
              {existing.map((r) => `#${r.number} (from ${r.from === "any" ? "anywhere" : r.from})`).join(", ")}.
            </p>
          ) : (
            <p role="alert" className="rounded-lg border border-destructive/50 bg-destructive/5 p-2 text-sm text-destructive">
              No rule allows SSH on port {port || "?"}. Enabling now with incoming
              set to {incoming} will cut off SSH, including your own session.
              Allow SSH from a source below first.
            </p>
          )}
          <Field label="Also allow SSH from (IP, CIDR or any) before enabling" htmlFor="fw-ssh-from">
            <Input id="fw-ssh-from" value={sshFrom} onChange={(e) => setSshFrom(e.target.value)} placeholder="203.0.113.0/24" className="h-7 w-56 font-mono" />
          </Field>
          {!covered && (
            <Check checked={force} onChange={setForce}>
              Enable without an SSH rule. I have another way in (console access).
            </Check>
          )}
          <RollbackOption enabled={rollback} minutes={minutes} onEnabled={setRollback} onMinutes={setMinutes} />
          <p className="text-xs text-muted-foreground">
            With rollback, the host backs up ufw&apos;s files and restores them
            after the delay unless you press Keep changes, which only works while
            the agent can still reach Zenstier. The script also refuses to enable
            unless a rule allows SSH, unless you tick the box above.
          </p>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={change.pending}>
            Cancel
          </Button>
          <Button
            disabled={change.pending || (!covered && !force)}
            onClick={() =>
              change.run(
                {
                  op: "ufw_enable",
                  sshPort: port,
                  sshFrom: sshFrom.trim(),
                  force: !covered && force,
                  rollbackMinutes: rollback ? minutes : undefined,
                },
                "Enabling ufw",
                onClose,
              )
            }
          >
            {change.pending ? "Sending…" : "Enable ufw"}
          </Button>
        </DialogFooter>
        <OutcomeNotice outcome={change.outcome} />
      </DialogContent>
    </Dialog>
  );
}

const DEFAULT_DIRECTIONS = { incoming: "Incoming", outgoing: "Outgoing", routed: "Routed" } as const;

function DefaultsDialog({
  firewall,
  change,
  onClose,
}: {
  firewall: FirewallFacts;
  change: ReturnType<typeof useChange>;
  onClose: () => void;
}) {
  const [direction, setDirection] = useState<keyof typeof DEFAULT_DIRECTIONS>("incoming");
  const [policy, setPolicy] = useState<keyof typeof POLICY_LABELS>("deny");
  const [ack, setAck] = useState(false);
  const [rollback, setRollback] = useState(true);
  const [minutes, setMinutes] = useState("5");
  const outgoingDeny = direction === "outgoing" && policy !== "allow";
  const incomingDeny = direction === "incoming" && policy !== "allow";
  const noSsh = incomingDeny && firewall.status === "active" && sshRules(firewall.rules, 22).length === 0;

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Default policies</DialogTitle>
          <DialogDescription>
            What happens to traffic no rule matches. Now: incoming {firewall.default_incoming ?? "?"},
            outgoing {firewall.default_outgoing ?? "?"}, routed {firewall.default_routed ?? "?"}.
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <div className="flex flex-wrap gap-2">
            <Field label="Traffic">
              <Choice value={direction} items={DEFAULT_DIRECTIONS} onChange={setDirection} label="Traffic" />
            </Field>
            <Field label="Policy">
              <Choice value={policy} items={POLICY_LABELS} onChange={setPolicy} label="Policy" />
            </Field>
          </div>
          {noSsh && (
            <p role="alert" className="text-sm text-destructive">
              ufw is active and no rule allows SSH on port 22. Denying incoming
              traffic may cut off SSH. Use rollback, or add an SSH rule first.
            </p>
          )}
          {outgoingDeny && (
            <div role="alert" className="space-y-2 rounded-lg border border-destructive/50 bg-destructive/5 p-2 text-sm text-destructive">
              <p>
                Denying outgoing traffic can cut the agent itself off from
                Zenstier: it connects out to the broker on port 8883, and needs
                DNS and HTTPS for file transfers and updates. Without allow-out
                rules for those, this device goes offline and only the automatic
                rollback can bring it back. Rollback is required for this change.
              </p>
              <Check checked={ack} onChange={setAck}>
                Allow-out rules cover the agent&apos;s connections
              </Check>
            </div>
          )}
          <RollbackOption enabled={rollback} minutes={minutes} onEnabled={setRollback} onMinutes={setMinutes} forced={outgoingDeny} />
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={change.pending}>
            Cancel
          </Button>
          <Button
            disabled={change.pending || (outgoingDeny && !ack)}
            onClick={() =>
              change.run(
                {
                  op: "ufw_default",
                  direction,
                  policy,
                  acknowledgeAgentRisk: outgoingDeny && ack,
                  rollbackMinutes: rollback || outgoingDeny ? minutes : undefined,
                },
                "Changing the default policy",
                onClose,
              )
            }
          >
            {change.pending ? "Sending…" : `Set ${direction} to ${policy}`}
          </Button>
        </DialogFooter>
        <OutcomeNotice outcome={change.outcome} />
      </DialogContent>
    </Dialog>
  );
}

function InstallButton({ change, pkg }: { change: ReturnType<typeof useChange>; pkg: "ufw" | "fail2ban" }) {
  return (
    <Button
      size="sm"
      variant="outline"
      disabled={change.pending}
      onClick={() => change.run({ op: "install", package: pkg }, `Installing ${pkg}`)}
    >
      {change.pending ? "Sending…" : `Install ${pkg}`}
    </Button>
  );
}

// ── fail2ban ─────────────────────────────────────────────────────────────────

function Fail2banPanel({
  deviceId,
  fail2ban,
  manage,
}: DeviceFirewallProps & { manage: boolean }) {
  const change = useChange(deviceId);
  if (!fail2ban) return null;

  const heading = (
    <h3 className="text-base font-medium">
      fail2ban{" "}
      {fail2ban.installed && (
        <Badge variant={fail2ban.running ? "default" : "outline"}>{fail2ban.running ? "running" : "stopped"}</Badge>
      )}
    </h3>
  );

  if (!fail2ban.installed) {
    return (
      <section className="space-y-3">
        {heading}
        <p className="text-sm text-muted-foreground">fail2ban is not installed on this host.</p>
        {manage && <InstallButton change={change} pkg="fail2ban" />}
        <OutcomeNotice outcome={change.outcome} />
      </section>
    );
  }

  const managedIgnore = (fail2ban.managed?.ignoreip ?? []).filter((a) => a !== "127.0.0.1/8" && a !== "::1");

  return (
    <section className="space-y-4">
      {heading}
      <p className="text-sm text-muted-foreground">
        {fail2ban.version ? `Version ${fail2ban.version}. ` : ""}
        {fail2ban.running
          ? `${fail2ban.jails.length} active jail${fail2ban.jails.length === 1 ? "" : "s"}, ${fail2ban.total_banned} IP${fail2ban.total_banned === 1 ? "" : "s"} banned now.`
          : "The server is not running, so nothing is being banned."}
      </p>
      {fail2ban.error && <p className="text-sm text-destructive">Could not read everything: {fail2ban.error}</p>}
      {manage && (
        <div className="flex flex-wrap gap-2">
          {fail2ban.running ? (
            <Button size="sm" variant="outline" disabled={change.pending} onClick={() => change.run({ op: "f2b_service", action: "stop" }, "Stopping fail2ban")}>
              Stop fail2ban
            </Button>
          ) : (
            <Button size="sm" disabled={change.pending} onClick={() => change.run({ op: "f2b_service", action: "start" }, "Starting fail2ban")}>
              Start fail2ban
            </Button>
          )}
        </div>
      )}
      <OutcomeNotice outcome={change.outcome} />

      {fail2ban.jails.length > 0 && (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Jail</TableHead>
              <TableHead>Max retries</TableHead>
              <TableHead>Find time</TableHead>
              <TableHead>Ban time</TableHead>
              <TableHead>Failed</TableHead>
              <TableHead>Banned now / total</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {fail2ban.jails.map((j) => (
              <TableRow key={j.name}>
                <TableCell className="font-mono text-xs">{j.name}</TableCell>
                <TableCell className="text-xs">{j.maxretry || "—"}</TableCell>
                <TableCell className="text-xs">{j.findtime ? duration(j.findtime) : "—"}</TableCell>
                <TableCell className="text-xs">{j.bantime ? duration(j.bantime) : "—"}</TableCell>
                <TableCell className="text-xs">
                  {j.currently_failed} / {j.total_failed}
                </TableCell>
                <TableCell className="text-xs">
                  {j.currently_banned} / {j.total_banned}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}

      <BannedList fail2ban={fail2ban} manage={manage} change={change} />
      {manage && fail2ban.running && fail2ban.jails.length > 0 && <BanForm fail2ban={fail2ban} change={change} />}
      <IgnoreList managed={managedIgnore} fail2ban={fail2ban} manage={manage} change={change} />
      {manage && <JailForm fail2ban={fail2ban} change={change} />}
    </section>
  );
}

function BannedList({
  fail2ban,
  manage,
  change,
}: {
  fail2ban: Fail2banFacts;
  manage: boolean;
  change: ReturnType<typeof useChange>;
}) {
  const rows = fail2ban.jails.flatMap((j) => j.banned.map((ip) => ({ jail: j.name, ip })));
  return (
    <div className="space-y-2">
      <p className="text-sm font-medium">Banned IPs</p>
      {rows.length === 0 ? (
        <p className="text-sm text-muted-foreground">Nobody is banned right now.</p>
      ) : (
        <ul className="divide-y rounded-lg border text-sm">
          {rows.map(({ jail, ip }) => (
            <li key={`${jail}-${ip}`} className="flex items-center justify-between gap-2 px-3 py-1.5">
              <span>
                <span className="font-mono">{ip}</span>{" "}
                <span className="text-xs text-muted-foreground">in {jail}</span>
              </span>
              {manage && (
                <Button
                  size="xs"
                  variant="ghost"
                  disabled={change.pending}
                  onClick={() => change.run({ op: "f2b_unban", jail, ip }, `Unbanning ${ip}`)}
                >
                  Unban
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
      {fail2ban.jails.some((j) => j.banned_truncated) && (
        <p className="text-xs text-muted-foreground">Long ban lists are cut to their first 500 entries.</p>
      )}
    </div>
  );
}

function BanForm({ fail2ban, change }: { fail2ban: Fail2banFacts; change: ReturnType<typeof useChange> }) {
  const jails = Object.fromEntries(fail2ban.jails.map((j) => [j.name, j.name])) as Record<string, string>;
  const [jail, setJail] = useState(fail2ban.jails.find((j) => j.name === "sshd")?.name ?? fail2ban.jails[0]!.name);
  const [ip, setIp] = useState("");
  return (
    <form
      className="flex flex-wrap items-end gap-2"
      onSubmit={(e) => {
        e.preventDefault();
        change.run({ op: "f2b_ban", jail, ip: ip.trim() }, `Banning ${ip.trim()}`);
      }}
    >
      <Field label="Ban an IP in">
        <Choice value={jail} items={jails} onChange={setJail} label="Jail" className="w-44" />
      </Field>
      <Field label="IP address" htmlFor="f2b-ban-ip">
        <Input id="f2b-ban-ip" value={ip} onChange={(e) => setIp(e.target.value)} placeholder="198.51.100.23" className="h-7 w-48 font-mono" />
      </Field>
      <Button type="submit" size="sm" variant="outline" disabled={change.pending || !ip.trim()}>
        Ban
      </Button>
    </form>
  );
}

function IgnoreList({
  managed,
  fail2ban,
  manage,
  change,
}: {
  managed: string[];
  fail2ban: Fail2banFacts;
  manage: boolean;
  change: ReturnType<typeof useChange>;
}) {
  const [address, setAddress] = useState("");
  // Entries set elsewhere (jail.local) also apply; show them, read-only.
  const effective = [...new Set(fail2ban.jails.flatMap((j) => j.ignoreip))];
  return (
    <div className="space-y-2">
      <p className="text-sm font-medium">Never ban (ignoreip)</p>
      <p className="text-xs text-muted-foreground">
        Addresses fail2ban never bans in any jail, such as your office or VPN.
        Zenstier keeps its entries in /etc/fail2ban/jail.d/zenstier.local.
      </p>
      {managed.length > 0 ? (
        <ul className="divide-y rounded-lg border text-sm">
          {managed.map((a) => (
            <li key={a} className="flex items-center justify-between px-3 py-1.5">
              <span className="font-mono">{a}</span>
              {manage && (
                <Button
                  size="xs"
                  variant="ghost"
                  disabled={change.pending}
                  onClick={() => change.run({ op: "f2b_ignore_remove", address: a }, `Removing ${a} from ignoreip`)}
                >
                  Remove
                </Button>
              )}
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-sm text-muted-foreground">Zenstier has not added any.</p>
      )}
      {effective.length > 0 && (
        <p className="text-xs text-muted-foreground">
          In effect on running jails: <span className="font-mono">{effective.join(" ")}</span>
        </p>
      )}
      {manage && (
        <form
          className="flex flex-wrap items-end gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            change.run({ op: "f2b_ignore_add", address: address.trim() }, `Adding ${address.trim()} to ignoreip`, () =>
              setAddress(""),
            );
          }}
        >
          <Field label="IP or CIDR" htmlFor="f2b-ignore">
            <Input id="f2b-ignore" value={address} onChange={(e) => setAddress(e.target.value)} placeholder="203.0.113.0/24" className="h-7 w-56 font-mono" />
          </Field>
          <Button type="submit" size="sm" variant="outline" disabled={change.pending || !address.trim()}>
            Never ban
          </Button>
        </form>
      )}
    </div>
  );
}

function JailForm({ fail2ban, change }: { fail2ban: Fail2banFacts; change: ReturnType<typeof useChange> }) {
  const names = [...new Set([...fail2ban.available_jails, ...fail2ban.jails.map((j) => j.name)])].sort();
  const items = Object.fromEntries((names.length ? names : ["sshd"]).map((n) => [n, n])) as Record<string, string>;
  const settingsFor = (name: string) => {
    const managed = fail2ban.managed?.jails.find((j) => j.name === name);
    const running = fail2ban.jails.find((j) => j.name === name);
    const pick = (a?: number, b?: number, fallback = 0) => (a && a > 0 ? a : b && b > 0 ? b : fallback);
    return {
      enabled: managed ? managed.enabled : true,
      maxretry: String(pick(managed?.maxretry, running?.maxretry, 5)),
      findtime: String(Math.round(pick(managed?.findtime, running?.findtime, 600) / 60)),
      bantime: String(Math.round(pick(managed?.bantime, running?.bantime, 3600) / 60)),
    };
  };
  const [jail, setJail] = useState(items.sshd ? "sshd" : (names[0] ?? "sshd"));
  const [s, setS] = useState(() => settingsFor(jail));

  return (
    <form
      className="space-y-3 rounded-lg border p-3"
      onSubmit={(e) => {
        e.preventDefault();
        change.run(
          {
            op: "f2b_jail",
            jail,
            enabled: s.enabled,
            maxretry: s.maxretry,
            findtime: Number(s.findtime) * 60,
            bantime: Number(s.bantime) * 60,
          },
          `Configuring the ${jail} jail`,
        );
      }}
    >
      <p className="text-sm font-medium">Configure a jail</p>
      <div className="flex flex-wrap items-end gap-2">
        <Field label="Jail">
          <Choice
            value={jail}
            items={items}
            onChange={(v) => {
              setJail(v);
              setS(settingsFor(v));
            }}
            label="Jail"
            className="w-48"
          />
        </Field>
        <Field label="Max retries" htmlFor="f2b-maxretry">
          <Input id="f2b-maxretry" type="number" min={1} max={100} value={s.maxretry} onChange={(e) => setS({ ...s, maxretry: e.target.value })} className="h-7 w-20" />
        </Field>
        <Field label="Find time (min)" htmlFor="f2b-findtime">
          <Input id="f2b-findtime" type="number" min={1} max={43200} value={s.findtime} onChange={(e) => setS({ ...s, findtime: e.target.value })} className="h-7 w-24" />
        </Field>
        <Field label="Ban time (min)" htmlFor="f2b-bantime">
          <Input id="f2b-bantime" type="number" min={1} max={525600} value={s.bantime} onChange={(e) => setS({ ...s, bantime: e.target.value })} className="h-7 w-24" />
        </Field>
      </div>
      <Check checked={s.enabled} onChange={(v) => setS({ ...s, enabled: v })}>
        Enabled
      </Check>
      <p className="text-xs text-muted-foreground">
        Written to /etc/fail2ban/jail.d/zenstier.local. fail2ban checks the
        configuration first; if it rejects it, the previous file is restored and
        nothing is reloaded.
      </p>
      <Button type="submit" size="sm" disabled={change.pending}>
        {change.pending ? "Sending…" : "Save jail"}
      </Button>
    </form>
  );
}
