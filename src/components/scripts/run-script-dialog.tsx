"use client";

import * as React from "react";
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
  DialogTrigger,
} from "@/components/ui/dialog";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useEventStream } from "@/components/realtime/event-stream";
import { runScriptAction, type RunScriptResult } from "@/app/_actions/scripts";
import {
  MAX_COMMAND_LENGTH,
  envNameFor,
  formatDefault,
  renderScriptCommand,
  validateParamValues,
  type Interpreter,
  type ScriptParam,
} from "@/lib/scripts";
import { PlayIcon } from "lucide-react";

export interface RunnableScript {
  id: string;
  name: string;
  version: number;
  interpreter: Interpreter;
  body: string;
  parameters: ScriptParam[];
}

export interface RunTargetDevice {
  deviceId: string;
  name: string;
  status: string;
}

export interface RunTargetGroup {
  id: string;
  name: string;
  deviceCount: number;
}

const DEVICES = "__devices__";

function initialValues(params: ScriptParam[]): Record<string, string> {
  // An unticked checkbox means false, so booleans always carry a value.
  return Object.fromEntries(
    params.map((p) => [p.name, formatDefault(p) ?? (p.type === "boolean" ? "false" : "")]),
  );
}

export function RunScriptDialog({
  script,
  devices,
  groups,
  size = "sm",
}: {
  script: RunnableScript;
  devices: RunTargetDevice[];
  groups: RunTargetGroup[];
  size?: "sm" | "default";
}) {
  const { status: liveStatus, runs } = useEventStream();
  const [open, setOpen] = React.useState(false);
  const [values, setValues] = React.useState(() => initialValues(script.parameters));
  const [target, setTarget] = React.useState(DEVICES);
  const [selected, setSelected] = React.useState<string[]>([]);
  const [broadcast, setBroadcast] = React.useState(false);
  const [timeoutSec, setTimeoutSec] = React.useState("60");
  const [result, setResult] = React.useState<RunScriptResult | null>(null);
  const [pending, startTransition] = React.useTransition();

  const statusOf = (d: RunTargetDevice) => liveStatus[d.deviceId]?.status ?? d.status;
  const nameOf = (deviceId: string) => devices.find((d) => d.deviceId === deviceId)?.name ?? deviceId;
  const group = groups.find((g) => g.id === target) ?? null;

  // The same validation and wrapper the server applies, so the operator sees
  // exactly what will run before confirming. The server checks again.
  const validated = validateParamValues(script.parameters, values);
  const preview = validated.ok
    ? renderScriptCommand({
        name: script.name,
        version: script.version,
        interpreter: script.interpreter,
        body: script.body,
        params: script.parameters,
        values: validated.values,
      })
    : null;
  const tooLong = preview !== null && preview.length > MAX_COMMAND_LENGTH;
  const timeoutMs = Math.round(Number(timeoutSec) * 1000);
  const timeoutOk = Number.isFinite(timeoutMs) && timeoutMs >= 1000 && timeoutMs <= 3_600_000;
  const hasTarget = group ? true : selected.length > 0;
  const canRun = validated.ok && !tooLong && timeoutOk && hasTarget && !pending;

  const targetLabels: Record<string, string> = {
    [DEVICES]: "Specific devices",
    ...Object.fromEntries(groups.map((g) => [g.id, `Group: ${g.name}`])),
  };

  function reset() {
    setResult(null);
  }

  function submit() {
    startTransition(async () => {
      const r = await runScriptAction(script.id, {
        version: script.version,
        parameters: values,
        deviceIds: group ? [] : selected,
        groupId: group?.id ?? null,
        broadcast: Boolean(group && broadcast),
        timeoutMs,
      });
      setResult(r);
    });
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        setOpen(next);
        if (!next) reset();
      }}
    >
      <DialogTrigger
        render={
          <Button size={size}>
            <PlayIcon />
            Run
          </Button>
        }
      />
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>
            Run {script.name} <span className="text-muted-foreground">v{script.version}</span>
          </DialogTitle>
          <DialogDescription>
            Runs as root through the normal command path: rate limits, history
            and the audit log apply, and the audit entry names this script,
            version and values.
          </DialogDescription>
        </DialogHeader>

        {result?.ok ? (
          <RunOutput result={result} runs={runs} nameOf={nameOf} />
        ) : (
          <div className="space-y-4">
            {script.parameters.length > 0 && (
              <div className="space-y-3">
                <p className="text-sm font-medium">Parameters</p>
                {script.parameters.map((p) => (
                  <ParamField
                    key={p.name}
                    param={p}
                    value={values[p.name] ?? ""}
                    onChange={(v) => setValues((prev) => ({ ...prev, [p.name]: v }))}
                  />
                ))}
              </div>
            )}

            <div className="space-y-2">
              <p className="text-sm font-medium">Targets</p>
              <div className="flex flex-wrap items-center gap-2">
                <Select
                  value={target}
                  items={targetLabels}
                  onValueChange={(v) => v && setTarget(v)}
                >
                  <SelectTrigger className="w-56" size="sm">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={DEVICES}>Specific devices</SelectItem>
                    {groups.map((g) => (
                      <SelectItem key={g.id} value={g.id}>
                        Group: {g.name} ({g.deviceCount})
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                {group && (
                  <label className="flex items-center gap-1.5 text-sm">
                    <Checkbox
                      checked={broadcast}
                      onCheckedChange={(checked) => setBroadcast(checked === true)}
                    />
                    One broadcast message
                  </label>
                )}
                <label className="ml-auto flex items-center gap-1.5 text-sm text-muted-foreground">
                  Timeout
                  <Input
                    value={timeoutSec}
                    onChange={(e) => setTimeoutSec(e.target.value)}
                    inputMode="numeric"
                    aria-invalid={!timeoutOk}
                    className="w-20"
                  />
                  s
                </label>
              </div>

              {!group && (
                <div className="grid max-h-56 gap-1 overflow-y-auto rounded-lg border p-2 sm:grid-cols-2">
                  {devices.length === 0 && (
                    <p className="text-sm text-muted-foreground">No devices enrolled yet.</p>
                  )}
                  {devices.map((d) => {
                    const online = statusOf(d) === "ONLINE";
                    return (
                      <label
                        key={d.deviceId}
                        className={`flex items-center gap-2 rounded-md p-1.5 text-sm ${
                          online ? "cursor-pointer hover:bg-accent/50" : "opacity-50"
                        }`}
                      >
                        <Checkbox
                          checked={selected.includes(d.deviceId)}
                          disabled={!online}
                          onCheckedChange={() =>
                            setSelected((prev) =>
                              prev.includes(d.deviceId)
                                ? prev.filter((x) => x !== d.deviceId)
                                : [...prev, d.deviceId],
                            )
                          }
                        />
                        <span
                          className={`size-2 shrink-0 rounded-full ${
                            online ? "bg-emerald-500" : "bg-muted-foreground/40"
                          }`}
                        />
                        <span className="truncate">{d.name}</span>
                      </label>
                    );
                  })}
                </div>
              )}
            </div>

            <details className="rounded-lg border p-2 text-xs">
              <summary className="cursor-pointer text-muted-foreground">
                Command that will be sent
                {preview ? ` (${preview.length} characters)` : ""}
              </summary>
              <pre className="mt-2 max-h-64 overflow-auto rounded bg-muted p-2 font-mono whitespace-pre-wrap break-all">
                {preview ?? "Fix the parameters to see the command."}
              </pre>
            </details>

            {!validated.ok && <p className="text-sm text-destructive">{validated.error}</p>}
            {tooLong && (
              <p className="text-sm text-destructive">
                With these values the command is {preview!.length} characters;
                the limit is {MAX_COMMAND_LENGTH}.
              </p>
            )}
            {result?.error && <p className="text-sm text-destructive">{result.error}</p>}
          </div>
        )}

        <DialogFooter>
          {result?.ok ? (
            <Button variant="outline" onClick={reset}>
              Run again
            </Button>
          ) : (
            <Button onClick={submit} disabled={!canRun}>
              {pending
                ? "Dispatching…"
                : group
                  ? `Run v${script.version} on ${group.name}`
                  : `Run v${script.version} on ${selected.length} device${selected.length === 1 ? "" : "s"}`}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function ParamField({
  param,
  value,
  onChange,
}: {
  param: ScriptParam;
  value: string;
  onChange: (value: string) => void;
}) {
  const id = `param-${param.name}`;
  const label = (
    <label htmlFor={id} className="flex flex-wrap items-baseline gap-x-2 text-sm">
      <span className="font-mono">{param.name}</span>
      {param.required && <span className="text-xs text-destructive">required</span>}
      <code className="text-xs text-muted-foreground">${envNameFor(param.name)}</code>
    </label>
  );
  const hint = param.description && (
    <p className="text-xs text-muted-foreground">{param.description}</p>
  );

  if (param.type === "boolean") {
    return (
      <div className="space-y-1">
        <div className="flex items-center gap-2">
          <Checkbox
            id={id}
            checked={value === "true"}
            onCheckedChange={(checked) => onChange(checked === true ? "true" : "false")}
          />
          {label}
        </div>
        {hint}
      </div>
    );
  }

  if (param.type === "enum") {
    const items = Object.fromEntries(param.options.map((o) => [o, o]));
    return (
      <div className="space-y-1">
        {label}
        <Select value={value || null} items={items} onValueChange={(v) => onChange(v ?? "")}>
          <SelectTrigger id={id} className="w-56" size="sm">
            <SelectValue placeholder="Choose…" />
          </SelectTrigger>
          <SelectContent>
            {param.options.map((o) => (
              <SelectItem key={o} value={o}>
                {o}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {hint}
      </div>
    );
  }

  return (
    <div className="space-y-1">
      {label}
      <Input
        id={id}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        inputMode={param.type === "number" ? "decimal" : undefined}
        maxLength={param.type === "string" ? param.maxLength : undefined}
        className="font-mono"
      />
      {param.type === "string" && param.pattern && (
        <p className="text-xs text-muted-foreground">
          Must match <code>{param.pattern}</code>
        </p>
      )}
      {hint}
    </div>
  );
}

function RunOutput({
  result,
  runs,
  nameOf,
}: {
  result: RunScriptResult;
  runs: ReturnType<typeof useEventStream>["runs"];
  nameOf: (deviceId: string) => string;
}) {
  if (result.approval) {
    return (
      <div className="space-y-1 text-sm">
        <p className="font-medium text-amber-600 dark:text-amber-400">
          Waiting for approval: nothing has run yet.
        </p>
        {result.approval.reasons.map((r) => (
          <p key={r} className="text-muted-foreground">
            Reason: {r}
          </p>
        ))}
        <p className="text-muted-foreground">
          Another member can approve it under Approvals until{" "}
          {new Date(result.approval.expiresAt).toLocaleTimeString()}. Output then
          appears in the command history.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-2">
      <p className="text-sm text-muted-foreground">
        Dispatched to {result.dispatched.length} device
        {result.dispatched.length === 1 ? "" : "s"}. Output also lands in the
        audit log&apos;s command history.
      </p>
      {result.skipped.map((s) => (
        <p key={s.deviceId} className="text-sm text-amber-600 dark:text-amber-400">
          {nameOf(s.deviceId)}: skipped ({s.reason})
        </p>
      ))}
      <div className="max-h-[50vh] space-y-3 overflow-y-auto rounded-lg bg-zinc-950 p-3 font-mono text-xs text-zinc-100">
        {result.dispatched.map((d) => {
          const run = runs[d.commandId];
          const text = run?.lines.map((l) => l.data).join("") ?? "";
          const failed = run?.finished && (run.exitCode == null || run.exitCode !== 0);
          return (
            <div key={d.commandId}>
              <div className="flex items-center gap-2 text-cyan-400">
                ── {nameOf(d.deviceId)}
                {run?.finished && (
                  <Badge variant={failed ? "destructive" : "secondary"}>
                    exit {run.exitCode ?? "?"}
                  </Badge>
                )}
              </div>
              {text && <pre className="whitespace-pre-wrap break-all">{text}</pre>}
              {run?.error && <div className="text-red-400">{run.error}</div>}
              {!run?.finished && <div className="text-zinc-500">running…</div>}
            </div>
          );
        })}
      </div>
    </div>
  );
}
