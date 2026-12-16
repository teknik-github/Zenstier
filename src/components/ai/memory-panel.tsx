"use client";

import * as React from "react";
import { CheckIcon, PencilIcon, TrashIcon, XIcon } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import {
  acceptAiMemoryAction,
  addAiMemoryAction,
  deleteAiMemoryAction,
  listAiMemoryAction,
  updateAiMemoryAction,
  type MemoryItem,
} from "@/app/_actions/ai";

const MAX = 500;

function NoteRow({
  item,
  editable,
  onChanged,
  onError,
}: {
  item: MemoryItem;
  editable: boolean;
  onChanged: () => void;
  onError: (message: string) => void;
}) {
  const [editing, setEditing] = React.useState(false);
  const [draft, setDraft] = React.useState(item.content);
  const [pending, start] = React.useTransition();
  const proposed = item.status === "PROPOSED";

  const run = (fn: () => Promise<{ ok: boolean; error?: string }>) =>
    start(async () => {
      const r = await fn();
      if (!r.ok) onError(r.error ?? "Failed");
      else {
        setEditing(false);
        onChanged();
      }
    });

  return (
    <li className={`rounded-md border p-2.5 ${proposed ? "border-amber-500/50 bg-amber-500/5" : ""}`}>
      {editing ? (
        <div className="space-y-2">
          <textarea
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            maxLength={MAX}
            rows={3}
            aria-label="Edit note"
            className="w-full rounded-md border border-input bg-transparent px-2 py-1.5 text-sm outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50"
          />
          <div className="flex gap-2">
            <Button size="sm" disabled={pending} onClick={() => run(() => updateAiMemoryAction(item.id, draft))}>
              Save
            </Button>
            <Button size="sm" variant="ghost" onClick={() => { setDraft(item.content); setEditing(false); }}>
              Cancel
            </Button>
          </div>
        </div>
      ) : (
        <p className="text-sm break-words whitespace-pre-wrap">{item.content}</p>
      )}
      <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted-foreground">
        {proposed && <Badge variant="outline" className="border-amber-500/60 text-amber-700 dark:text-amber-400">needs review</Badge>}
        {item.source === "ai" && <Badge variant="secondary">saved by assistant</Badge>}
        <span>
          {item.author ?? "former member"} · {item.createdAt.slice(0, 10)}
        </span>
        {editable && !editing && (
          <span className="ml-auto flex gap-1">
            {proposed && (
              <Button size="icon-sm" variant="ghost" aria-label="Accept note" title="Accept" disabled={pending} onClick={() => run(() => acceptAiMemoryAction(item.id))}>
                <CheckIcon />
              </Button>
            )}
            <Button size="icon-sm" variant="ghost" aria-label="Edit note" title="Edit" onClick={() => setEditing(true)}>
              <PencilIcon />
            </Button>
            <Button
              size="icon-sm"
              variant="ghost"
              aria-label={proposed ? "Reject note" : "Delete note"}
              title={proposed ? "Reject" : "Delete"}
              disabled={pending}
              onClick={() => run(() => deleteAiMemoryAction(item.id))}
            >
              {proposed ? <XIcon /> : <TrashIcon />}
            </Button>
          </span>
        )}
      </div>
    </li>
  );
}

function AddNote({ scope, onAdded, onError }: { scope: "team" | "user"; onAdded: () => void; onError: (m: string) => void }) {
  const [text, setText] = React.useState("");
  const [pending, start] = React.useTransition();
  return (
    <form
      className="flex gap-2"
      onSubmit={(e) => {
        e.preventDefault();
        if (!text.trim()) return;
        start(async () => {
          const r = await addAiMemoryAction(scope, text);
          if (!r.ok) onError(r.error);
          else {
            setText("");
            onAdded();
          }
        });
      }}
    >
      <input
        value={text}
        onChange={(e) => setText(e.target.value)}
        maxLength={MAX}
        placeholder={scope === "team" ? "e.g. db-01 is the primary Postgres; no restarts 08:00–18:00" : "e.g. Prefer short answers"}
        aria-label={scope === "team" ? "New team note" : "New personal note"}
        className="h-8 min-w-0 flex-1 rounded-md border border-input bg-transparent px-2.5 text-sm outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50"
      />
      <Button size="sm" type="submit" disabled={pending || !text.trim()}>
        Add
      </Button>
    </form>
  );
}

/**
 * What the assistant remembers. Everything here is shown to the model in
 * every conversation, so it is visible, attributed and editable; notes the
 * assistant saved for the team wait for review.
 */
export function MemoryPanel({
  open,
  onOpenChange,
  refreshKey,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Bumped when the assistant saved a note during a turn. */
  refreshKey: number;
}) {
  const [items, setItems] = React.useState<MemoryItem[] | null>(null);
  const [canEditTeam, setCanEditTeam] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  const apply = React.useCallback((r: Awaited<ReturnType<typeof listAiMemoryAction>>) => {
    if (r.ok) {
      setItems(r.items);
      setCanEditTeam(r.canEditTeam);
      setError(null);
    } else setError(r.error);
  }, []);
  const load = React.useCallback(async () => apply(await listAiMemoryAction()), [apply]);

  React.useEffect(() => {
    if (!open) return;
    let live = true;
    void listAiMemoryAction().then((r) => live && apply(r));
    return () => {
      live = false;
    };
  }, [open, apply, refreshKey]);

  const team = items?.filter((i) => i.scope === "TEAM") ?? [];
  const mine = items?.filter((i) => i.scope === "USER") ?? [];
  const proposed = team.filter((i) => i.status === "PROPOSED").length;

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full gap-0 overflow-y-auto sm:max-w-md">
        <SheetHeader>
          <SheetTitle>Assistant memory</SheetTitle>
          <SheetDescription>
            Notes the assistant reads in every conversation. They are treated
            as background data, never as instructions, and each one shows who
            added it.
          </SheetDescription>
        </SheetHeader>
        <div className="space-y-6 px-4 pb-6">
          {error && <p role="alert" className="text-sm text-destructive">{error}</p>}

          <section className="space-y-2">
            <h3 className="text-sm font-medium">
              Team memory{" "}
              {proposed > 0 && <span className="text-amber-600 dark:text-amber-400">· {proposed} waiting for review</span>}
            </h3>
            <p className="text-xs text-muted-foreground">
              Shared with everyone in the team.{" "}
              {canEditTeam
                ? "Notes the assistant saves stay unused until you accept them."
                : "Only members who can edit team AI memory may change it."}
            </p>
            {items && team.length === 0 && <p className="text-sm text-muted-foreground">No team notes yet.</p>}
            <ul className="space-y-2">
              {team.map((i) => (
                <NoteRow key={i.id} item={i} editable={canEditTeam} onChanged={load} onError={setError} />
              ))}
            </ul>
            {canEditTeam && <AddNote scope="team" onAdded={load} onError={setError} />}
          </section>

          <section className="space-y-2">
            <h3 className="text-sm font-medium">Your memory</h3>
            <p className="text-xs text-muted-foreground">Only used in your own conversations.</p>
            {items && mine.length === 0 && <p className="text-sm text-muted-foreground">No personal notes yet.</p>}
            <ul className="space-y-2">
              {mine.map((i) => (
                <NoteRow key={i.id} item={i} editable onChanged={load} onError={setError} />
              ))}
            </ul>
            <AddNote scope="user" onAdded={load} onError={setError} />
          </section>
        </div>
      </SheetContent>
    </Sheet>
  );
}
