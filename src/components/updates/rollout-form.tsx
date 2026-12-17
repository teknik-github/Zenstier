"use client";

import { useActionState, useState } from "react";
import { useFormStatus } from "react-dom";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { createRolloutAction, type RolloutActionState } from "@/app/_actions/rollouts";
import { ROLLOUT_LIMITS as L, resolveCanaryCount } from "@/lib/rollout-plan";

export interface ScopeDeviceView {
  deviceId: string;
  groupId: string | null;
  online: boolean;
  updateTo: string | null;
}

const ALL = "__all__";

const CANARY_MODES = { count: "devices", percent: "% of devices" } as const;

function SubmitButton({ disabled }: { disabled: boolean }) {
  const { pending } = useFormStatus();
  return (
    <Button type="submit" disabled={disabled || pending}>
      {pending ? "Starting…" : "Start rollout"}
    </Button>
  );
}

function NumberField({
  name,
  label,
  unit,
  value,
  onChange,
  range,
}: {
  name: string;
  label: string;
  unit: string;
  value: string;
  onChange: (v: string) => void;
  range: { min: number; max: number };
}) {
  return (
    <label className="flex flex-col gap-1 text-sm">
      <span className="text-xs text-muted-foreground">{label}</span>
      <span className="flex items-center gap-1">
        <Input
          name={name}
          type="number"
          value={value}
          onChange={(e) => onChange(e.target.value)}
          min={range.min}
          max={range.max}
          required
          className="w-24"
        />
        <span className="text-xs text-muted-foreground">{unit}</span>
      </span>
    </label>
  );
}

export function RolloutForm({
  devices,
  groups,
  activeRollout,
  approvalBlocked,
}: {
  devices: ScopeDeviceView[];
  groups: { id: string; name: string }[];
  activeRollout: boolean;
  approvalBlocked: boolean;
}) {
  const [state, formAction] = useActionState<RolloutActionState, FormData>(
    createRolloutAction,
    {},
  );
  const [scope, setScope] = useState(ALL);
  const [canaryMode, setCanaryMode] = useState<keyof typeof CANARY_MODES>("count");
  const [canarySize, setCanarySize] = useState("1");
  const [waveSize, setWaveSize] = useState("5");
  const [waveInterval, setWaveInterval] = useState("10");
  const [threshold, setThreshold] = useState("20");
  const [updateTimeout, setUpdateTimeout] = useState("10");
  const [soak, setSoak] = useState("5");

  const inScope = devices.filter((d) => scope === ALL || d.groupId === scope);
  const eligible = inScope.filter((d) => d.updateTo !== null);
  const eligibleOnline = eligible.filter((d) => d.online).length;
  const size = Number(canarySize);
  const canary =
    Number.isInteger(size) && size > 0
      ? resolveCanaryCount(
          canaryMode === "percent" ? { percent: size } : { count: size },
          eligible.length,
        )
      : 0;
  const wave = Number(waveSize);
  const waves =
    canary > 0 && Number.isInteger(wave) && wave > 0
      ? Math.ceil((eligible.length - canary) / wave)
      : null;

  const scopeLabels: Record<string, string> = {
    [ALL]: "All devices",
    ...Object.fromEntries(groups.map((g) => [g.id, `Group: ${g.name}`])),
  };

  const blocked = activeRollout || approvalBlocked || eligibleOnline === 0;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">New rollout</CardTitle>
      </CardHeader>
      <CardContent>
        <form action={formAction} className="space-y-4">
          <div className="flex flex-wrap items-end gap-3">
            <label className="flex flex-col gap-1 text-sm">
              <span className="text-xs text-muted-foreground">Scope</span>
              <Select
                name="groupId"
                value={scope}
                items={scopeLabels}
                onValueChange={(v) => v && setScope(v)}
              >
                <SelectTrigger className="w-56" aria-label="Scope">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={ALL}>All devices</SelectItem>
                  {groups.map((g) => (
                    <SelectItem key={g.id} value={g.id}>
                      Group: {g.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </label>
            <label className="flex flex-col gap-1 text-sm">
              <span className="text-xs text-muted-foreground">Canary</span>
              <span className="flex items-center gap-1">
                <Input
                  name="canarySize"
                  type="number"
                  value={canarySize}
                  onChange={(e) => setCanarySize(e.target.value)}
                  min={canaryMode === "percent" ? L.canaryPercent.min : L.canaryCount.min}
                  max={canaryMode === "percent" ? L.canaryPercent.max : L.canaryCount.max}
                  required
                  className="w-20"
                />
                <Select
                  name="canaryMode"
                  value={canaryMode}
                  items={CANARY_MODES}
                  onValueChange={(v) => v && setCanaryMode(v as keyof typeof CANARY_MODES)}
                >
                  <SelectTrigger className="w-36" aria-label="Canary size unit">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="count">{CANARY_MODES.count}</SelectItem>
                    <SelectItem value="percent">{CANARY_MODES.percent}</SelectItem>
                  </SelectContent>
                </Select>
              </span>
            </label>
            <NumberField
              name="waveSize"
              label="Wave size"
              unit="devices"
              value={waveSize}
              onChange={setWaveSize}
              range={L.waveSize}
            />
            <NumberField
              name="waveIntervalMinutes"
              label="Between waves"
              unit="min"
              value={waveInterval}
              onChange={setWaveInterval}
              range={L.waveIntervalMinutes}
            />
            <NumberField
              name="failureThresholdPercent"
              label="Halt when a wave fails above"
              unit="%"
              value={threshold}
              onChange={setThreshold}
              range={L.failureThresholdPercent}
            />
            <NumberField
              name="updateTimeoutMinutes"
              label="Back on new version within"
              unit="min"
              value={updateTimeout}
              onChange={setUpdateTimeout}
              range={L.updateTimeoutMinutes}
            />
            <NumberField
              name="soakMinutes"
              label="Then stays online for"
              unit="min"
              value={soak}
              onChange={setSoak}
              range={L.soakMinutes}
            />
          </div>

          <label className="flex items-start gap-2 text-sm">
            <Checkbox name="maintenanceOnly" value="on" className="mt-0.5" />
            <span>
              Only send inside maintenance windows
              <span className="block text-xs text-muted-foreground">
                Devices outside a window wait for their next one; updates already sent are never interrupted when a window closes.
              </span>
            </span>
          </label>

          <p className="text-sm" aria-live="polite">
            {inScope.length} device{inScope.length === 1 ? "" : "s"} in scope.{" "}
            {eligible.length === 0 ? (
              <span className="text-muted-foreground">
                None needs an update: each is current or has no signed release for its arch.
              </span>
            ) : (
              <>
                <strong>{eligible.length}</strong> need the update ({eligibleOnline} online now).
                {canary > 0 && (
                  <>
                    {" "}
                    Canary: {canary} device{canary === 1 ? "" : "s"}
                    {waves !== null && waves > 0
                      ? `, then ${waves} wave${waves === 1 ? "" : "s"} of up to ${wave}.`
                      : "."}
                  </>
                )}
              </>
            )}
          </p>

          <p className="text-xs text-muted-foreground">
            Any canary failure halts the rollout. A device counts as updated once
            it reconnects on the new version and stays online in the same agent
            process for the soak period. Offline devices are picked up by a
            later wave if they come back, and skipped if they are still offline
            when the rest is done. Devices that join the scope later are not
            included.
          </p>

          {activeRollout && (
            <p className="text-sm text-muted-foreground">
              A rollout is already running or paused. Cancel it or let it finish
              to start another.
            </p>
          )}
          {approvalBlocked && (
            <p className="text-sm text-muted-foreground">
              The team&apos;s approval policy is on, so only a member who can
              approve commands may start a rollout.
            </p>
          )}
          {state.error && (
            <p role="alert" className="text-sm text-destructive">
              {state.error}
            </p>
          )}
          <SubmitButton disabled={blocked} />
        </form>
      </CardContent>
    </Card>
  );
}
