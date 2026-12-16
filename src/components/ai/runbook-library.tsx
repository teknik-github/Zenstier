"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import {
  acceptRunbookDraftAction,
  createRunbookAction,
  deleteRunbookAction,
  rejectRunbookDraftAction,
  updateRunbookAction,
} from "@/app/_actions/ai-automation";
import type { DiffLine } from "@/server/modules/ai/runbook-rules";

export interface ScriptOption {
  id: string;
  name: string;
}

interface Content {
  title: string;
  whenToUse: string;
  steps: string;
  tags: string[];
  scriptIds: string[];
}

const EMPTY: Content = { title: "", whenToUse: "", steps: "", tags: [], scriptIds: [] };

const textareaClass =
  "w-full rounded-md border border-input bg-transparent px-2 py-1.5 font-mono text-xs outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50";

type Mode = { kind: "create" } | { kind: "edit"; id: string; version: number } | { kind: "accept"; draftId: string };

/** Create, edit, or accept-with-edits. */
export function RunbookEditor({
  mode,
  scripts,
  initial = EMPTY,
  onCancel,
}: {
  mode: Mode;
  scripts: ScriptOption[];
  initial?: Content;
  onCancel?: () => void;
}) {
  const router = useRouter();
  const [form, setForm] = React.useState(initial);
  const [tags, setTags] = React.useState(initial.tags.join(", "));
  const [note, setNote] = React.useState("");
  const [error, setError] = React.useState<string | null>(null);
  const [pending, startTransition] = React.useTransition();
  const set = <K extends keyof Content>(k: K, v: Content[K]) => setForm((f) => ({ ...f, [k]: v }));

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    const content = { ...form, tags: tags.split(",").map((t) => t.trim()).filter(Boolean) };
    startTransition(async () => {
      if (mode.kind === "create") {
        const r = await createRunbookAction(content);
        if (!r.ok) return setError(r.error);
        router.push(`/dashboard/ai/runbooks?id=${r.id}`);
      } else if (mode.kind === "edit") {
        const r = await updateRunbookAction(mode.id, { ...content, expectedVersion: mode.version, changeNote: note });
        if (!r.ok) return setError(r.error);
        router.push(`/dashboard/ai/runbooks?id=${mode.id}`);
      } else {
        const r = await acceptRunbookDraftAction(mode.draftId, content);
        if (!r.ok) return setError(r.error);
        onCancel?.();
      }
    });
  };

  return (
    <form onSubmit={submit} className="space-y-3">
      <Input value={form.title} onChange={(e) => set("title", e.target.value)} placeholder="Title" maxLength={120} required />
      <Input value={form.whenToUse} onChange={(e) => set("whenToUse", e.target.value)} placeholder="When to use (symptoms, alert names)" maxLength={1000} required />
      <textarea
        value={form.steps}
        onChange={(e) => set("steps", e.target.value)}
        rows={12}
        maxLength={20000}
        required
        aria-label="Steps (markdown)"
        placeholder={"1. Check …\n2. If …, then …"}
        className={textareaClass}
      />
      <Input value={tags} onChange={(e) => setTags(e.target.value)} placeholder="Tags, comma-separated" />
      {scripts.length > 0 && (
        <details className="rounded-md border p-2 text-sm">
          <summary className="cursor-pointer">Linked scripts: {form.scriptIds.length || "none"}</summary>
          <div className="mt-2 grid max-h-40 grid-cols-2 gap-1 overflow-auto">
            {scripts.map((s) => (
              <label key={s.id} className="flex items-center gap-2">
                <Checkbox
                  checked={form.scriptIds.includes(s.id)}
                  onCheckedChange={(c) => set("scriptIds", c ? [...form.scriptIds, s.id] : form.scriptIds.filter((x) => x !== s.id))}
                />
                <span className="truncate font-mono text-xs">{s.name}</span>
              </label>
            ))}
          </div>
        </details>
      )}
      {mode.kind === "edit" && (
        <Input value={note} onChange={(e) => setNote(e.target.value)} placeholder="What changed (optional)" maxLength={500} />
      )}
      {error && <p className="text-sm text-destructive">{error}</p>}
      <div className="flex gap-2">
        <Button type="submit" disabled={pending}>
          {pending ? "Saving…" : mode.kind === "accept" ? "Accept with these edits" : "Save"}
        </Button>
        {mode.kind === "accept" ? (
          <Button type="button" variant="ghost" onClick={onCancel}>
            Cancel
          </Button>
        ) : (
          <Button type="button" variant="ghost" onClick={() => router.push(mode.kind === "edit" ? `/dashboard/ai/runbooks?id=${mode.id}` : "/dashboard/ai/runbooks")}>
            Cancel
          </Button>
        )}
      </div>
    </form>
  );
}

export function DeleteRunbookButton({ id }: { id: string }) {
  const router = useRouter();
  const [pending, startTransition] = React.useTransition();
  const [confirm, setConfirm] = React.useState(false);
  return (
    <Button
      size="sm"
      variant="destructive"
      disabled={pending}
      onClick={() => {
        if (!confirm) return setConfirm(true);
        startTransition(async () => {
          const r = await deleteRunbookAction(id);
          if (r.ok) router.push("/dashboard/ai/runbooks");
        });
      }}
    >
      {confirm ? "Delete with its history?" : "Delete"}
    </Button>
  );
}

export interface DraftView extends Content {
  id: string;
  scriptNames: string[];
  rationale: string;
  proposedBy: string;
  channel: string;
  createdAt: string;
  runbookTitle: string | null;
  baseVersion: number | null;
  currentVersion: number | null;
  changed: string[];
  stepsDiff: DiffLine[] | null;
  previous: { title: string; whenToUse: string; tags: string[]; scriptNames: string[] } | null;
}

const DIFF_CLASS: Record<DiffLine["op"], string> = {
  " ": "text-muted-foreground",
  "+": "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
  "-": "bg-red-500/10 text-red-700 line-through dark:text-red-400",
};

export function DraftReview({ draft, scripts }: { draft: DraftView; scripts: ScriptOption[] }) {
  const [editing, setEditing] = React.useState(false);
  const [note, setNote] = React.useState("");
  const [error, setError] = React.useState<string | null>(null);
  const [pending, startTransition] = React.useTransition();
  const stale = draft.baseVersion !== null && draft.currentVersion !== null && draft.baseVersion !== draft.currentVersion;

  const act = (fn: () => Promise<{ ok: true } | { ok: false; error: string }>) =>
    startTransition(async () => {
      const r = await fn();
      setError(r.ok ? null : r.error);
    });

  return (
    <div className="rounded-lg border p-3 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant={draft.runbookTitle ? "secondary" : "default"}>{draft.runbookTitle ? "change" : "new runbook"}</Badge>
        <span className="font-medium">{draft.title}</span>
        {draft.runbookTitle && (
          <span className="text-xs text-muted-foreground">
            to &ldquo;{draft.runbookTitle}&rdquo; v{draft.baseVersion}
            {stale ? ` (now v${draft.currentVersion}: stale)` : ""}
          </span>
        )}
      </div>
      <p className="mt-1 text-xs text-muted-foreground">
        Drafted by the assistant in {draft.proposedBy}&apos;s {draft.channel} session on {draft.createdAt}
        {draft.rationale ? ` · “${draft.rationale}”` : ""}
      </p>

      {editing ? (
        <div className="mt-3">
          <RunbookEditor mode={{ kind: "accept", draftId: draft.id }} scripts={scripts} initial={draft} onCancel={() => setEditing(false)} />
        </div>
      ) : (
        <div className="mt-3 space-y-2">
          {draft.previous && draft.changed.length > 0 && (
            <p className="text-xs">Changes: {draft.changed.join(", ")}</p>
          )}
          {draft.previous && draft.changed.includes("title") && (
            <p className="text-xs"><span className="line-through">{draft.previous.title}</span> → {draft.title}</p>
          )}
          {(!draft.previous || draft.changed.includes("whenToUse")) && (
            <p>
              <span className="font-medium">When to use:</span> {draft.whenToUse}
            </p>
          )}
          {(!draft.previous || draft.changed.includes("tags")) && draft.tags.length > 0 && (
            <p className="text-xs">Tags: {draft.tags.join(", ")}</p>
          )}
          {(!draft.previous || draft.changed.includes("scriptIds")) && (
            <p className="text-xs">Linked scripts: {draft.scriptNames.join(", ") || "none"}</p>
          )}
          {draft.stepsDiff ? (
            <pre className="max-h-96 overflow-auto rounded-md bg-muted p-2 text-xs break-words whitespace-pre-wrap">
              {draft.stepsDiff.map((l, i) => (
                <div key={i} className={DIFF_CLASS[l.op]}>
                  {l.op} {l.text}
                </div>
              ))}
            </pre>
          ) : (
            (!draft.previous || draft.changed.includes("steps")) && (
              <pre className="max-h-96 overflow-auto rounded-md bg-muted p-2 text-xs break-words whitespace-pre-wrap">{draft.steps}</pre>
            )
          )}
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" disabled={pending || stale} onClick={() => act(() => acceptRunbookDraftAction(draft.id))}>
              Accept
            </Button>
            <Button size="sm" variant="outline" disabled={pending || stale} onClick={() => setEditing(true)}>
              Edit and accept
            </Button>
            <Input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Reason (optional)" className="h-8 max-w-56" maxLength={500} />
            <Button size="sm" variant="destructive" disabled={pending} onClick={() => act(() => rejectRunbookDraftAction(draft.id, note || undefined))}>
              Reject
            </Button>
          </div>
        </div>
      )}
      {error && <p className="mt-2 text-sm text-destructive">{error}</p>}
    </div>
  );
}
