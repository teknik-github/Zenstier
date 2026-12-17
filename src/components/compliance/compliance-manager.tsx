"use client";

import * as React from "react";
import Link from "next/link";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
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
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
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
import {
  deleteComplianceRuleAction,
  saveComplianceRuleAction,
  toggleComplianceRuleAction,
  type ComplianceActionState,
} from "@/app/_actions/compliance";
import {
  RULE_TYPE_LABELS,
  SEVERITY_LABELS,
  SEVERITY_RANK,
  type ComplianceSeverityName,
  type ComplianceStatusName,
  type RuleConfig,
  type RuleType,
} from "@/lib/compliance";
import { PlusIcon, ShieldCheckIcon, ShieldOffIcon } from "lucide-react";
import { SeverityBadge, StatusMark, formatUtc } from "./compliance-status";

type Counts = Record<ComplianceStatusName, number>;

export interface ComplianceRuleRow {
  id: string;
  name: string;
  config: RuleConfig | null;
  description: string;
  severity: ComplianceSeverityName;
  enabled: boolean;
  scope: "ALL" | "GROUP";
  groupId: string | null;
  groupName: string | null;
  counts: Counts;
}

export interface ComplianceDevice {
  deviceId: string;
  name: string;
  online: boolean;
}

export interface ComplianceResultRow {
  ruleId: string;
  deviceId: string;
  status: ComplianceStatusName;
  detail: string;
  since: string;
  evaluatedAt: string;
}

const ALL_DEVICES = "__all__";

function scopeLabel(rule: ComplianceRuleRow): string {
  if (rule.scope === "ALL") return "all devices";
  return rule.groupName ? `group: ${rule.groupName}` : "group deleted, matches nothing";
}

export function ComplianceManager({
  rules,
  devices,
  results,
  groups,
  canManage,
}: {
  rules: ComplianceRuleRow[];
  devices: ComplianceDevice[];
  results: ComplianceResultRow[];
  groups: { id: string; name: string }[];
  canManage: boolean;
}) {
  const [editing, setEditing] = React.useState<ComplianceRuleRow | "new" | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [pending, startTransition] = React.useTransition();

  const run = (fn: () => Promise<ComplianceActionState>) =>
    startTransition(async () => {
      const r = await fn();
      setError(r.error ?? null);
    });

  const ruleById = React.useMemo(() => new Map(rules.map((r) => [r.id, r])), [rules]);
  const deviceById = React.useMemo(
    () => new Map(devices.map((d) => [d.deviceId, d])),
    [devices],
  );
  const cell = React.useMemo(
    () => new Map(results.map((r) => [`${r.ruleId}:${r.deviceId}`, r])),
    [results],
  );

  // Worst first, then the longest-standing drift.
  const violations = React.useMemo(
    () =>
      results
        .filter((r) => r.status === "FAIL" && ruleById.has(r.ruleId))
        .sort((a, b) => {
          const sa = SEVERITY_RANK[ruleById.get(a.ruleId)!.severity];
          const sb = SEVERITY_RANK[ruleById.get(b.ruleId)!.severity];
          return sb - sa || a.since.localeCompare(b.since);
        }),
    [results, ruleById],
  );

  const perDevice = React.useMemo(() => {
    const m = new Map<string, Counts>();
    for (const r of results) {
      const c = m.get(r.deviceId) ?? { PASS: 0, FAIL: 0, UNKNOWN: 0 };
      c[r.status] += 1;
      m.set(r.deviceId, c);
    }
    return m;
  }, [results]);

  const evaluated = devices.filter((d) => perDevice.has(d.deviceId));
  const failingDevices = evaluated.filter((d) => perDevice.get(d.deviceId)!.FAIL > 0).length;
  const unknownDevices = evaluated.filter((d) => {
    const c = perDevice.get(d.deviceId)!;
    return c.FAIL === 0 && c.UNKNOWN > 0;
  }).length;
  const compliantDevices = evaluated.length - failingDevices - unknownDevices;

  const matrixRules = rules.filter((r) => r.enabled);

  return (
    <div className="space-y-6">
      {error && (
        <p className="rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive">
          {error}
        </p>
      )}

      <div className="grid gap-3 sm:grid-cols-3">
        <Summary label="Compliant devices" value={compliantDevices} total={evaluated.length} />
        <Summary
          label="Devices with violations"
          value={failingDevices}
          total={evaluated.length}
          tone={failingDevices ? "fail" : undefined}
        />
        <Summary
          label="Devices that could not be checked fully"
          value={unknownDevices}
          total={evaluated.length}
          tone={unknownDevices ? "unknown" : undefined}
        />
      </div>

      {violations.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Violations ({violations.length})</CardTitle>
          </CardHeader>
          <CardContent className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Device</TableHead>
                  <TableHead>Rule</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead>Detail</TableHead>
                  <TableHead>Failing since</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {violations.map((v) => {
                  const rule = ruleById.get(v.ruleId)!;
                  const device = deviceById.get(v.deviceId);
                  return (
                    <TableRow key={`${v.ruleId}:${v.deviceId}`}>
                      <TableCell>
                        <Link
                          href={`/dashboard/devices/${v.deviceId}`}
                          className="font-medium hover:underline"
                        >
                          {device?.name ?? v.deviceId}
                        </Link>
                      </TableCell>
                      <TableCell>{rule.name}</TableCell>
                      <TableCell>
                        <SeverityBadge severity={rule.severity} />
                      </TableCell>
                      <TableCell className="max-w-md whitespace-normal text-xs text-muted-foreground">
                        {v.detail}
                      </TableCell>
                      <TableCell className="text-xs whitespace-nowrap text-muted-foreground">
                        {formatUtc(v.since)}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader className="flex flex-row items-center justify-between">
          <CardTitle className="text-base">Rules ({rules.length})</CardTitle>
          {canManage && (
            <Button size="sm" onClick={() => setEditing("new")}>
              <PlusIcon />
              New rule
            </Button>
          )}
        </CardHeader>
        <CardContent className="space-y-2">
          {rules.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              No rules yet. A rule states one thing that should be true on a
              host, such as no telnet listening, sshd running, or no pending
              security updates.
            </p>
          ) : (
            rules.map((rule) => (
              <div
                key={rule.id}
                className={`rounded-lg border p-3 ${rule.enabled && rule.counts.FAIL ? "border-destructive/50" : ""}`}
              >
                <div className="flex flex-wrap items-center gap-2">
                  {rule.enabled ? (
                    <ShieldCheckIcon className="size-4 shrink-0 text-muted-foreground" />
                  ) : (
                    <ShieldOffIcon className="size-4 shrink-0 text-muted-foreground" />
                  )}
                  <span className="font-medium">{rule.name}</span>
                  <SeverityBadge severity={rule.severity} />
                  <Badge variant="outline">{scopeLabel(rule)}</Badge>
                  {!rule.enabled && <Badge variant="secondary">disabled</Badge>}
                  {canManage && (
                    <div className="ml-auto flex gap-2">
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={pending || !rule.config}
                        onClick={() => setEditing(rule)}
                      >
                        Edit
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={pending}
                        onClick={() => run(() => toggleComplianceRuleAction(rule.id, !rule.enabled))}
                      >
                        {rule.enabled ? "Disable" : "Enable"}
                      </Button>
                      <AlertDialog>
                        <AlertDialogTrigger
                          render={
                            <Button size="sm" variant="destructive" disabled={pending}>
                              Delete
                            </Button>
                          }
                        />
                        <AlertDialogContent>
                          <AlertDialogHeader>
                            <AlertDialogTitle>Delete {rule.name}?</AlertDialogTitle>
                            <AlertDialogDescription>
                              Its results and drift history are removed too.
                              To stop checking but keep the history, disable it
                              instead.
                            </AlertDialogDescription>
                          </AlertDialogHeader>
                          <AlertDialogFooter>
                            <AlertDialogCancel>Cancel</AlertDialogCancel>
                            <AlertDialogAction
                              variant="destructive"
                              onClick={() => run(() => deleteComplianceRuleAction(rule.id))}
                            >
                              Delete rule
                            </AlertDialogAction>
                          </AlertDialogFooter>
                        </AlertDialogContent>
                      </AlertDialog>
                    </div>
                  )}
                </div>
                <p className="mt-1.5 text-sm text-muted-foreground">
                  {rule.config ? `${RULE_TYPE_LABELS[rule.config.type]}: ` : ""}
                  {rule.description}
                </p>
                {rule.enabled && (
                  <p className="mt-1.5 flex flex-wrap gap-3 text-xs">
                    <span className="text-emerald-700 dark:text-emerald-400">
                      {rule.counts.PASS} pass
                    </span>
                    <span className={rule.counts.FAIL ? "font-medium text-destructive" : "text-muted-foreground"}>
                      {rule.counts.FAIL} fail
                    </span>
                    <span className={rule.counts.UNKNOWN ? "text-amber-700 dark:text-amber-400" : "text-muted-foreground"}>
                      {rule.counts.UNKNOWN} unknown
                    </span>
                  </p>
                )}
              </div>
            ))
          )}
        </CardContent>
      </Card>

      {matrixRules.length > 0 && devices.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Devices × rules</CardTitle>
          </CardHeader>
          <CardContent className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Device</TableHead>
                  {matrixRules.map((r) => (
                    <TableHead key={r.id} className="max-w-32 truncate" title={r.description}>
                      {r.name}
                    </TableHead>
                  ))}
                </TableRow>
              </TableHeader>
              <TableBody>
                {devices.map((d) => (
                  <TableRow key={d.deviceId}>
                    <TableCell>
                      <Link
                        href={`/dashboard/devices/${d.deviceId}`}
                        className="flex items-center gap-2 font-medium hover:underline"
                      >
                        <span
                          className={`size-2 rounded-full ${d.online ? "bg-emerald-500" : "bg-muted-foreground/40"}`}
                          aria-hidden
                        />
                        {d.name}
                      </Link>
                    </TableCell>
                    {matrixRules.map((r) => {
                      const result = cell.get(`${r.id}:${d.deviceId}`);
                      return (
                        <TableCell key={r.id}>
                          {result ? (
                            <StatusMark status={result.status} title={result.detail} />
                          ) : (
                            <span className="text-xs text-muted-foreground" title="Outside this rule's scope">
                              n/a
                            </span>
                          )}
                        </TableCell>
                      );
                    })}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            <p className="pt-2 text-xs text-muted-foreground">
              Hover a cell for the detail. Unknown means the inventory cannot
              answer the question yet, for example because it has not been
              collected or a section was shortened to fit the message size
              limit.
            </p>
          </CardContent>
        </Card>
      )}

      {canManage && editing && (
        <RuleDialog
          key={editing === "new" ? "new" : editing.id}
          rule={editing === "new" ? null : editing}
          groups={groups}
          onClose={() => setEditing(null)}
        />
      )}
    </div>
  );
}

function Summary({
  label,
  value,
  total,
  tone,
}: {
  label: string;
  value: number;
  total: number;
  tone?: "fail" | "unknown";
}) {
  const color =
    tone === "fail"
      ? "text-destructive"
      : tone === "unknown"
        ? "text-amber-700 dark:text-amber-400"
        : "";
  return (
    <div className="rounded-lg border p-3">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className={`text-2xl font-semibold tabular-nums ${color}`}>
        {value}
        <span className="text-sm font-normal text-muted-foreground"> / {total}</span>
      </p>
    </div>
  );
}

// ── Rule form ────────────────────────────────────────────────────────────────

interface Draft {
  name: string;
  severity: ComplianceSeverityName;
  groupId: string;
  type: RuleType;
  proto: "tcp" | "udp" | "any";
  port: string;
  publicOnly: boolean;
  service: string;
  serviceExpect: "active" | "inactive";
  pkg: string;
  pkgExpect: "installed" | "absent";
  minVersion: string;
  maxAgeHours: string;
  defaultExpect: "deny" | "reject";
  /** One address or CIDR per line or comma. */
  allowedSources: string;
  jail: string;
}

function draftFrom(rule: ComplianceRuleRow | null): Draft {
  const d: Draft = {
    name: rule?.name ?? "",
    severity: rule?.severity ?? "WARNING",
    groupId: rule?.scope === "GROUP" && rule.groupId ? rule.groupId : ALL_DEVICES,
    type: rule?.config?.type ?? "port_closed",
    proto: "tcp",
    port: "",
    publicOnly: false,
    service: "",
    serviceExpect: "active",
    pkg: "",
    pkgExpect: "installed",
    minVersion: "",
    maxAgeHours: "24",
    defaultExpect: "deny",
    allowedSources: "",
    jail: "sshd",
  };
  const c = rule?.config;
  if (c?.type === "port_closed") {
    Object.assign(d, { proto: c.proto, port: String(c.port), publicOnly: c.publicOnly });
  } else if (c?.type === "service") {
    Object.assign(d, { service: c.service, serviceExpect: c.expect });
  } else if (c?.type === "package") {
    Object.assign(d, { pkg: c.package, pkgExpect: c.expect, minVersion: c.minVersion ?? "" });
  } else if (c?.type === "facts_fresh") {
    d.maxAgeHours = String(c.maxAgeHours);
  } else if (c?.type === "firewall_default_incoming") {
    d.defaultExpect = c.expect;
  } else if (c?.type === "firewall_port_restricted") {
    Object.assign(d, { proto: c.proto, port: String(c.port), allowedSources: c.allowedSources.join("\n") });
  } else if (c?.type === "fail2ban_jail_active") {
    d.jail = c.jail;
  }
  return d;
}

/** Shapes the form into the config the server validates with zod. */
function configFrom(d: Draft) {
  switch (d.type) {
    case "port_closed":
      return { type: d.type, proto: d.proto, port: d.port, publicOnly: d.publicOnly };
    case "service":
      return { type: d.type, service: d.service, expect: d.serviceExpect };
    case "package":
      return {
        type: d.type,
        package: d.pkg,
        expect: d.pkgExpect,
        ...(d.pkgExpect === "installed" && d.minVersion.trim()
          ? { minVersion: d.minVersion }
          : {}),
      };
    case "no_security_updates":
      return { type: d.type };
    case "facts_fresh":
      return { type: d.type, maxAgeHours: d.maxAgeHours };
    case "firewall_enabled":
    case "fail2ban_running":
    case "agent_integrity":
      return { type: d.type };
    case "firewall_default_incoming":
      return { type: d.type, expect: d.defaultExpect };
    case "firewall_port_restricted":
      return {
        type: d.type,
        proto: d.proto,
        port: d.port,
        allowedSources: d.allowedSources
          .split(/[\s,]+/)
          .map((a) => a.trim())
          .filter(Boolean),
      };
    case "fail2ban_jail_active":
      return { type: d.type, jail: d.jail };
  }
}

const DEFAULT_EXPECT = { deny: "deny or reject", reject: "reject only" };

const PROTO_LABELS = { tcp: "TCP", udp: "UDP", any: "TCP or UDP" };
const SERVICE_EXPECT = { active: "must be running", inactive: "must not be running" };
const PACKAGE_EXPECT = { installed: "must be installed", absent: "must not be installed" };

function RuleDialog({
  rule,
  groups,
  onClose,
}: {
  rule: ComplianceRuleRow | null;
  groups: { id: string; name: string }[];
  onClose: () => void;
}) {
  const [draft, setDraft] = React.useState<Draft>(() => draftFrom(rule));
  const [error, setError] = React.useState<string | null>(null);
  const [pending, startTransition] = React.useTransition();
  const set = <K extends keyof Draft>(k: K, v: Draft[K]) =>
    setDraft((d) => ({ ...d, [k]: v }));

  const scopeItems: Record<string, string> = {
    [ALL_DEVICES]: "All devices",
    ...Object.fromEntries(groups.map((g) => [g.id, `Group: ${g.name}`])),
  };

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    startTransition(async () => {
      const r = await saveComplianceRuleAction(rule?.id ?? null, {
        name: draft.name,
        severity: draft.severity,
        groupId: draft.groupId === ALL_DEVICES ? null : draft.groupId,
        config: configFrom(draft),
      });
      if (r.error) setError(r.error);
      else onClose();
    });
  };

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{rule ? `Edit ${rule.name}` : "New compliance rule"}</DialogTitle>
          <DialogDescription>
            Saving re-checks every device in scope against its latest
            inventory.
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="space-y-4">
          <div className="space-y-1.5">
            <label htmlFor="compliance-name" className="block text-sm font-medium">
              Name
            </label>
            <Input
              id="compliance-name"
              value={draft.name}
              onChange={(e) => set("name", e.target.value)}
              placeholder="e.g. No telnet"
              maxLength={80}
              required
            />
          </div>

          <div className="flex flex-wrap gap-2">
            <Field label="Severity">
              <Select
                value={draft.severity}
                items={SEVERITY_LABELS}
                onValueChange={(v) => v && set("severity", v as ComplianceSeverityName)}
              >
                <SelectTrigger className="w-36" size="sm" aria-label="Severity">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {Object.entries(SEVERITY_LABELS).map(([k, label]) => (
                    <SelectItem key={k} value={k}>
                      {label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
            <Field label="Applies to">
              <Select
                value={draft.groupId}
                items={scopeItems}
                onValueChange={(v) => v && set("groupId", v)}
              >
                <SelectTrigger className="w-52" size="sm" aria-label="Applies to">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {Object.entries(scopeItems).map(([k, label]) => (
                    <SelectItem key={k} value={k}>
                      {label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
          </div>

          <Field label="Check">
            <Select
              value={draft.type}
              items={RULE_TYPE_LABELS}
              onValueChange={(v) => v && set("type", v as RuleType)}
            >
              <SelectTrigger className="w-64" size="sm" aria-label="Check">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {Object.entries(RULE_TYPE_LABELS).map(([k, label]) => (
                  <SelectItem key={k} value={k}>
                    {label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>

          {draft.type === "port_closed" && (
            <div className="space-y-2">
              <div className="flex flex-wrap items-end gap-2">
                <Field label="Protocol">
                  <Select
                    value={draft.proto}
                    items={PROTO_LABELS}
                    onValueChange={(v) => v && set("proto", v as Draft["proto"])}
                  >
                    <SelectTrigger className="w-36" size="sm" aria-label="Protocol">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {Object.entries(PROTO_LABELS).map(([k, label]) => (
                        <SelectItem key={k} value={k}>
                          {label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </Field>
                <Field label="Port">
                  <Input
                    type="number"
                    min={1}
                    max={65535}
                    value={draft.port}
                    onChange={(e) => set("port", e.target.value)}
                    aria-label="Port"
                    className="w-28"
                    required
                  />
                </Field>
              </div>
              <label className="flex items-center gap-2 text-sm">
                <Checkbox
                  checked={draft.publicOnly}
                  onCheckedChange={(v) => set("publicOnly", v === true)}
                />
                Allow it on loopback (127.0.0.0/8, ::1)
              </label>
            </div>
          )}

          {draft.type === "service" && (
            <div className="flex flex-wrap items-end gap-2">
              <Field label="systemd service">
                <Input
                  value={draft.service}
                  onChange={(e) => set("service", e.target.value)}
                  aria-label="systemd service"
                  placeholder="ssh"
                  className="w-48 font-mono"
                  required
                />
              </Field>
              <Select
                value={draft.serviceExpect}
                items={SERVICE_EXPECT}
                onValueChange={(v) => v && set("serviceExpect", v as Draft["serviceExpect"])}
              >
                <SelectTrigger className="w-48" size="sm" aria-label="Expected state">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {Object.entries(SERVICE_EXPECT).map(([k, label]) => (
                    <SelectItem key={k} value={k}>
                      {label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          )}

          {draft.type === "package" && (
            <div className="space-y-2">
              <div className="flex flex-wrap items-end gap-2">
                <Field label="Package">
                  <Input
                    value={draft.pkg}
                    onChange={(e) => set("pkg", e.target.value)}
                    aria-label="Package"
                    placeholder="openssh-server"
                    className="w-48 font-mono"
                    required
                  />
                </Field>
                <Select
                  value={draft.pkgExpect}
                  items={PACKAGE_EXPECT}
                  onValueChange={(v) => v && set("pkgExpect", v as Draft["pkgExpect"])}
                >
                  <SelectTrigger className="w-48" size="sm" aria-label="Expected state">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {Object.entries(PACKAGE_EXPECT).map(([k, label]) => (
                      <SelectItem key={k} value={k}>
                        {label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              {draft.pkgExpect === "installed" && (
                <Field label="Minimum version (optional)">
                  <Input
                    value={draft.minVersion}
                    onChange={(e) => set("minVersion", e.target.value)}
                    aria-label="Minimum version"
                    placeholder="e.g. 1:9.6p1-3ubuntu13.5"
                    className="w-64 font-mono"
                  />
                </Field>
              )}
              <p className="text-xs text-muted-foreground">
                Names match exactly. Versions are compared with dpkg rules on
                Debian and Ubuntu and rpm rules on RHEL-family hosts; on other
                package managers a minimum version is reported as unknown.
              </p>
            </div>
          )}

          {draft.type === "no_security_updates" && (
            <p className="text-xs text-muted-foreground">
              Fails while the host lists any pending update from a security
              source (apt <code>-security</code> pockets, dnf/yum security
              advisories). Hosts whose package manager does not classify
              updates report unknown.
            </p>
          )}

          {draft.type === "facts_fresh" && (
            <div className="space-y-2">
              <Field label="Maximum age (hours)">
                <Input
                  type="number"
                  min={1}
                  max={2160}
                  value={draft.maxAgeHours}
                  onChange={(e) => set("maxAgeHours", e.target.value)}
                  aria-label="Maximum age in hours"
                  className="w-28"
                  required
                />
              </Field>
              <p className="text-xs text-muted-foreground">
                Online agents refresh their inventory every 6 hours, so a limit
                above that flags hosts that have stopped reporting rather than
                ones between collections.
              </p>
            </div>
          )}

          {draft.type === "firewall_enabled" && (
            <p className="text-xs text-muted-foreground">
              Passes while ufw is active, or while firewalld or an nftables
              ruleset manages the host. Fails when no firewall filters traffic.
            </p>
          )}

          {draft.type === "firewall_default_incoming" && (
            <div className="space-y-2">
              <Field label="Default incoming policy must be">
                <Select
                  value={draft.defaultExpect}
                  items={DEFAULT_EXPECT}
                  onValueChange={(v) => v && set("defaultExpect", v as Draft["defaultExpect"])}
                >
                  <SelectTrigger className="w-48" size="sm" aria-label="Default incoming policy">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {Object.entries(DEFAULT_EXPECT).map(([k, label]) => (
                      <SelectItem key={k} value={k}>
                        {label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </Field>
              <p className="text-xs text-muted-foreground">
                Read from ufw. Hosts managed by another firewall report unknown.
              </p>
            </div>
          )}

          {draft.type === "firewall_port_restricted" && (
            <div className="space-y-2">
              <div className="flex flex-wrap items-end gap-2">
                <Field label="Protocol">
                  <Select
                    value={draft.proto}
                    items={PROTO_LABELS}
                    onValueChange={(v) => v && set("proto", v as Draft["proto"])}
                  >
                    <SelectTrigger className="w-36" size="sm" aria-label="Protocol">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {Object.entries(PROTO_LABELS).map(([k, label]) => (
                        <SelectItem key={k} value={k}>
                          {label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </Field>
                <Field label="Port">
                  <Input
                    type="number"
                    min={1}
                    max={65535}
                    value={draft.port}
                    onChange={(e) => set("port", e.target.value)}
                    aria-label="Port"
                    className="w-28"
                    required
                  />
                </Field>
              </div>
              <Field label="Allowed sources (one per line; empty: the port must not be allowed at all)">
                <textarea
                  value={draft.allowedSources}
                  onChange={(e) => set("allowedSources", e.target.value)}
                  aria-label="Allowed sources"
                  placeholder={"203.0.113.0/24\n2001:db8::/32"}
                  rows={3}
                  spellCheck={false}
                  className="w-full rounded-lg border border-input bg-transparent px-2.5 py-1.5 font-mono text-xs outline-none placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 dark:bg-input/30"
                />
              </Field>
              <p className="text-xs text-muted-foreground">
                Fails when an incoming ufw allow or limit rule covering the port
                names a source outside these networks, or any source, or when the
                default incoming policy is allow.
              </p>
            </div>
          )}

          {draft.type === "agent_integrity" && (
            <p className="text-xs text-muted-foreground">
              Fails while the agent&apos;s binary, unit files, configuration or
              TLS pins have changed outside Zenstier&apos;s own update and pin
              pushes, until someone accepts the change on the device page.
              Unknown until the agent first reports. An attacker with root on
              the host can forge the report, so this catches drift, not a
              determined intruder.
            </p>
          )}

          {draft.type === "fail2ban_running" && (
            <p className="text-xs text-muted-foreground">
              Fails when fail2ban is not installed or its server is not running.
            </p>
          )}

          {draft.type === "fail2ban_jail_active" && (
            <Field label="Jail">
              <Input
                value={draft.jail}
                onChange={(e) => set("jail", e.target.value)}
                aria-label="Jail"
                placeholder="sshd"
                className="w-48 font-mono"
                required
              />
            </Field>
          )}

          {error && <p className="text-sm text-destructive">{error}</p>}

          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose} disabled={pending}>
              Cancel
            </Button>
            <Button type="submit" disabled={pending}>
              {pending ? "Checking devices…" : rule ? "Save" : "Create rule"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="space-y-1">
      <span className="block text-xs text-muted-foreground">{label}</span>
      {children}
    </div>
  );
}
