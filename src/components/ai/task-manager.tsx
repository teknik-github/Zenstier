"use client";

import * as React from "react";
import Link from "next/link";
import { PauseIcon, PlayIcon, SparklesIcon } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import {
  deleteAiTaskAction,
  runAiTaskNowAction,
  saveAiTaskAction,
  setAiTaskStatusAction,
  type AutomationResult,
} from "@/app/_actions/ai-automation";

export interface TaskRunRow {
  id: string;
  trigger: string;
  status: string;
  reason: string | null;
  output: string;
  proposals: number;
  tokens: number;
  delivered: boolean;
  startedAt: string;
  sessionId: string | null;
}

export interface TaskRow {
  id: string;
  name: string;
  prompt: string;
  cron: string;
  cronLabel: string;
  status: string;
  deviceIds: string[];
  deviceNames: string[];
  notify: boolean;
  webhookUrl: string | null;
  nextRunAt: string | null;
  lastRunAt: string | null;
  lastStatus: string | null;
  pausedReason: string | null;
  runRequested: boolean;
  owner: string;
  mine: boolean;
  runs: TaskRunRow[];
}

const PRESETS: [string, string][] = [
  ["0 7 * * *", "daily 07:00"],
  ["0 7 * * 1-5", "weekdays 07:00"],
  ["0 6 * * 1", "Mondays 06:00"],
  ["0 * * * *", "hourly"],
];

const EXAMPLES = [
  "Summarise fleet health: devices offline, alerts firing, disks over 80%, and anything that changed since yesterday.",
  "List devices with pending security updates and whether they need a reboot, most urgent first.",
];

const STATUS_VARIANT: Record<string, "default" | "secondary" | "destructive" | "outline"> = {
  SUCCEEDED: "default",
  RUNNING: "secondary",
  SKIPPED: "outline",
  FAILED: "destructive",
};

const when = (iso: string | null) => (iso ? new Date(iso).toISOString().replace("T", " ").slice(0, 16) + " UTC" : "never");

const textareaClass =
  "w-full rounded-md border border-input bg-transparent px-2 py-1.5 text-sm outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50";

interface FormState {
  name: string;
  prompt: string;
  cron: string;
  deviceIds: string[];
  notify: boolean;
  webhookUrl: string;
}

const EMPTY: FormState = { name: "", prompt: "", cron: "0 7 * * *", deviceIds: [], notify: true, webhookUrl: "" };

function TaskForm({
  initial,
  taskId,
  devices,
  onDone,
}: {
  initial: FormState;
  taskId: string | null;
  devices: { deviceId: string; name: string }[];
  onDone: () => void;
}) {
  const [form, setForm] = React.useState(initial);
  const [error, setError] = React.useState<string | null>(null);
  const [pending, startTransition] = React.useTransition();
  const set = <K extends keyof FormState>(k: K, v: FormState[K]) => setForm((f) => ({ ...f, [k]: v }));

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    startTransition(async () => {
      const r = await saveAiTaskAction(taskId, {
        name: form.name,
        prompt: form.prompt,
        cron: form.cron,
        deviceIds: form.deviceIds,
        notify: form.notify,
        webhookUrl: form.webhookUrl.trim() || null,
      });
      if (r.ok) {
        setError(null);
        if (!taskId) setForm(EMPTY);
        onDone();
      } else setError(r.error);
    });
  };

  return (
    <form onSubmit={submit} className="space-y-3">
      <Input value={form.name} onChange={(e) => set("name", e.target.value)} placeholder="Name (e.g. morning fleet summary)" maxLength={80} required className="max-w-sm" />
      <div className="space-y-1">
        <textarea
          value={form.prompt}
          onChange={(e) => set("prompt", e.target.value)}
          rows={4}
          maxLength={4000}
          required
          aria-label="What the assistant should do"
          placeholder="What should the assistant look into and report?"
          className={textareaClass}
        />
        <div className="flex flex-wrap gap-1">
          {EXAMPLES.map((ex) => (
            <Button key={ex} type="button" size="sm" variant="ghost" className="h-auto py-0.5 text-xs text-muted-foreground" onClick={() => set("prompt", ex)}>
              {ex.slice(0, 48)}…
            </Button>
          ))}
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Input value={form.cron} onChange={(e) => set("cron", e.target.value)} aria-label="Cron schedule (UTC)" className="w-40 font-mono" required />
        {PRESETS.map(([cron, label]) => (
          <Button key={cron} type="button" size="sm" variant={form.cron === cron ? "secondary" : "outline"} onClick={() => set("cron", cron)}>
            {label}
          </Button>
        ))}
        <span className="text-xs text-muted-foreground">five-field cron, UTC</span>
      </div>
      {devices.length > 0 && (
        <details className="rounded-md border p-2 text-sm">
          <summary className="cursor-pointer">
            Devices in focus: {form.deviceIds.length ? `${form.deviceIds.length} selected` : "whole fleet"}
          </summary>
          <div className="mt-2 grid max-h-48 grid-cols-2 gap-1 overflow-auto md:grid-cols-3">
            {devices.map((d) => (
              <label key={d.deviceId} className="flex items-center gap-2">
                <Checkbox
                  checked={form.deviceIds.includes(d.deviceId)}
                  onCheckedChange={(c) =>
                    set("deviceIds", c ? [...form.deviceIds, d.deviceId] : form.deviceIds.filter((x) => x !== d.deviceId))
                  }
                />
                <span className="truncate">{d.name}</span>
              </label>
            ))}
          </div>
        </details>
      )}
      <label className="flex items-center gap-2 text-sm">
        <Checkbox checked={form.notify} onCheckedChange={(c) => set("notify", Boolean(c))} />
        Send each result to the team&apos;s alert channels (webhook and Telegram)
      </label>
      <Input
        value={form.webhookUrl}
        onChange={(e) => set("webhookUrl", e.target.value)}
        placeholder="Webhook for this task (optional, instead of the team's)"
        className="max-w-xl"
      />
      <p className="text-xs text-muted-foreground">
        The task runs with your permissions, and what it finds is posted where you choose. Results are labelled as AI
        output; proposed commands are never run automatically.
      </p>
      {error && <p className="text-sm text-destructive">{error}</p>}
      <div className="flex gap-2">
        <Button type="submit" disabled={pending}>
          {pending ? "Saving…" : taskId ? "Save task" : "Create task"}
        </Button>
        {taskId && (
          <Button type="button" variant="ghost" onClick={onDone}>
            Cancel
          </Button>
        )}
      </div>
    </form>
  );
}

export function TaskManager({
  tasks,
  devices,
  configured,
  canCreate,
}: {
  tasks: TaskRow[];
  devices: { deviceId: string; name: string }[];
  configured: boolean;
  canCreate: boolean;
}) {
  const [editing, setEditing] = React.useState<string | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [pending, startTransition] = React.useTransition();

  const run = (fn: () => Promise<AutomationResult>) =>
    startTransition(async () => {
      const r = await fn();
      setError(r.ok ? null : r.error);
    });

  return (
    <div className="space-y-6">
      {!configured && (
        <p className="rounded-md bg-amber-500/10 px-3 py-2 text-sm text-amber-700 dark:text-amber-400">
          No AI provider is configured, so tasks are skipped until one is (AI_API_KEY in .env).
        </p>
      )}
      {error && <p className="rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive">{error}</p>}

      {canCreate && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">New AI task</CardTitle>
          </CardHeader>
          <CardContent>
            <TaskForm initial={EMPTY} taskId={null} devices={devices} onDone={() => setError(null)} />
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Tasks ({tasks.length})</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          {tasks.length === 0 && <p className="text-sm text-muted-foreground">No AI tasks yet.</p>}
          {tasks.map((t) => (
            <div key={t.id} id={`task-${t.id}`} className="rounded-lg border p-3 target:border-primary">
              {editing === t.id ? (
                <TaskForm
                  taskId={t.id}
                  devices={devices}
                  initial={{ name: t.name, prompt: t.prompt, cron: t.cron, deviceIds: t.deviceIds, notify: t.notify, webhookUrl: t.webhookUrl ?? "" }}
                  onDone={() => setEditing(null)}
                />
              ) : (
                <>
                  <div className="flex flex-wrap items-center gap-2">
                    <SparklesIcon className="size-4 text-muted-foreground" />
                    <span className="font-medium">{t.name}</span>
                    <Badge variant="outline" className="font-mono">{t.cron}</Badge>
                    {t.status === "PAUSED" ? <Badge variant="secondary">paused</Badge> : <span className="text-xs text-muted-foreground">{t.cronLabel}</span>}
                    {t.notify && <Badge variant="outline">notifies</Badge>}
                    {t.runRequested && <Badge variant="secondary">run requested</Badge>}
                    <span className="text-xs text-muted-foreground">runs as {t.owner}</span>
                    <div className="ml-auto flex flex-wrap gap-2">
                      {t.mine && (
                        <Button size="sm" variant="outline" disabled={pending || t.runRequested || !configured} onClick={() => run(() => runAiTaskNowAction(t.id))}>
                          Run now
                        </Button>
                      )}
                      {t.mine && (
                        <Button size="sm" variant="outline" onClick={() => setEditing(t.id)}>
                          Edit
                        </Button>
                      )}
                      <Button size="sm" variant="outline" disabled={pending} onClick={() => run(() => setAiTaskStatusAction(t.id, t.status === "PAUSED"))}>
                        {t.status === "PAUSED" ? <PlayIcon /> : <PauseIcon />}
                        {t.status === "PAUSED" ? "Resume" : "Pause"}
                      </Button>
                      <Button size="sm" variant="destructive" disabled={pending} onClick={() => run(() => deleteAiTaskAction(t.id))}>
                        Delete
                      </Button>
                    </div>
                  </div>
                  <p className="mt-2 line-clamp-2 text-sm text-muted-foreground">{t.prompt}</p>
                  <p className="mt-1 text-xs text-muted-foreground">
                    {t.deviceNames.length ? `Devices: ${t.deviceNames.join(", ")}` : "Whole fleet"} · last run {when(t.lastRunAt)}
                    {t.lastStatus ? ` (${t.lastStatus})` : ""}
                    {t.nextRunAt ? ` · next ${when(t.nextRunAt)}` : ""}
                  </p>
                  {t.pausedReason && <p className="mt-1 text-xs text-destructive">Paused: {t.pausedReason}</p>}
                  {t.runs.length > 0 && (
                    <details className="mt-2">
                      <summary className="cursor-pointer text-sm">Run history ({t.runs.length})</summary>
                      <ul className="mt-2 space-y-2">
                        {t.runs.map((r) => (
                          <li key={r.id} className="rounded-md border p-2 text-sm">
                            <div className="flex flex-wrap items-center gap-2">
                              <Badge variant={STATUS_VARIANT[r.status] ?? "outline"}>{r.status.toLowerCase()}</Badge>
                              <span className="text-xs text-muted-foreground">
                                {when(r.startedAt)} · {r.trigger} · {r.tokens.toLocaleString("en-US")} tokens
                                {r.delivered ? " · sent" : ""}
                              </span>
                              {r.proposals > 0 && <Badge variant="outline">{r.proposals} proposed, not run</Badge>}
                              {r.sessionId && (
                                <Link href={`/dashboard/ai?session=${encodeURIComponent(r.sessionId)}`} className="ml-auto text-xs underline underline-offset-2">
                                  Open in AI console
                                </Link>
                              )}
                            </div>
                            {r.reason && <p className="mt-1 text-xs text-muted-foreground">{r.reason}</p>}
                            {r.output && (
                              <pre className="mt-2 max-h-80 overflow-auto rounded-md bg-muted p-2 text-xs break-words whitespace-pre-wrap">
                                {r.output}
                              </pre>
                            )}
                          </li>
                        ))}
                      </ul>
                      <p className="mt-2 text-xs text-muted-foreground">AI-generated; verify before acting.</p>
                    </details>
                  )}
                </>
              )}
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  );
}
