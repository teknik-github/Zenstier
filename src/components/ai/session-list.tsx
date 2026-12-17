"use client";

import * as React from "react";
import { DownloadIcon, MoreHorizontalIcon, PencilIcon, PlusIcon, SearchIcon, TrashIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  deleteAiSessionAction,
  listAiSessionsAction,
  renameAiSessionAction,
} from "@/app/_actions/ai";
import type { SessionListItem } from "@/server/modules/ai/session.service";

function ago(iso: string): string {
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  if (s < 86400 * 30) return `${Math.floor(s / 86400)}d ago`;
  return iso.slice(0, 10);
}

/** Past conversations: search (titles and content), open, rename, export, delete. */
export function SessionList({
  activeId,
  refreshKey,
  onOpen,
  onNew,
  onDeleted,
}: {
  activeId: string | null;
  /** Bumped after a turn so the list re-sorts and picks up new sessions. */
  refreshKey: number;
  onOpen: (id: string) => void;
  onNew: () => void;
  onDeleted: (id: string) => void;
}) {
  const [query, setQuery] = React.useState("");
  const [sessions, setSessions] = React.useState<SessionListItem[] | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [renaming, setRenaming] = React.useState<string | null>(null);
  const [draft, setDraft] = React.useState("");

  const load = React.useCallback(async (q: string) => {
    const r = await listAiSessionsAction(q || undefined);
    if (r.ok) {
      setSessions(r.sessions);
      setError(null);
    } else setError(r.error);
  }, []);

  // Debounced search; also reloads when a turn finishes.
  React.useEffect(() => {
    const t = setTimeout(() => void load(query), query ? 250 : 0);
    return () => clearTimeout(t);
  }, [query, load, refreshKey]);

  async function rename(id: string) {
    const r = await renameAiSessionAction(id, draft);
    if (!r.ok) setError(r.error);
    setRenaming(null);
    void load(query);
  }

  async function remove(id: string) {
    if (!window.confirm("Delete this conversation? Its proposals go with it; the audit log keeps what was run.")) return;
    const r = await deleteAiSessionAction(id);
    if (!r.ok) setError(r.error);
    else onDeleted(id);
    void load(query);
  }

  return (
    <aside className="flex min-h-0 flex-col gap-2 rounded-lg border p-2">
      <Button size="sm" onClick={onNew} className="justify-start">
        <PlusIcon />
        New conversation
      </Button>
      <div className="relative">
        <SearchIcon className="pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground" />
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search conversations"
          aria-label="Search conversations"
          className="h-8 w-full rounded-md border border-input bg-transparent pr-2 pl-7 text-sm outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50"
        />
      </div>
      {error && <p role="alert" className="px-1 text-xs text-destructive">{error}</p>}
      {/* On lg the list is positioned so a long history scrolls inside the
          aside instead of stretching the page. */}
      <div className="relative lg:min-h-40 lg:flex-1">
        <ul className="-mx-1 overflow-y-auto px-1 max-lg:max-h-60 lg:absolute lg:inset-0">
          {sessions?.length === 0 && (
            <li className="px-2 py-3 text-xs text-muted-foreground">
              {query ? "Nothing matches." : "No conversations yet."}
            </li>
          )}
          {sessions?.map((s) => (
            <li key={s.id} className="group relative">
              {renaming === s.id ? (
                <form
                  className="p-1"
                  onSubmit={(e) => {
                    e.preventDefault();
                    void rename(s.id);
                  }}
                >
                  <input
                    autoFocus
                    value={draft}
                    onChange={(e) => setDraft(e.target.value)}
                    onBlur={() => setRenaming(null)}
                    onKeyDown={(e) => e.key === "Escape" && setRenaming(null)}
                    maxLength={120}
                    aria-label="Conversation title"
                    className="h-7 w-full rounded border border-input bg-transparent px-2 text-sm outline-none focus-visible:border-ring"
                  />
                </form>
              ) : (
                <button
                  type="button"
                  onClick={() => onOpen(s.id)}
                  aria-current={activeId === s.id ? "true" : undefined}
                  className={`flex w-full flex-col rounded-md px-2 py-1.5 pr-8 text-left transition-colors ${
                    activeId === s.id ? "bg-accent text-accent-foreground" : "hover:bg-accent/50"
                  }`}
                >
                  <span className="truncate text-sm">{s.title}</span>
                  <span className="text-xs text-muted-foreground">
                    {ago(s.lastMessageAt)}
                    {s.channel !== "web" ? ` · ${s.channel}` : ""}
                  </span>
                </button>
              )}
              {renaming !== s.id && (
                <DropdownMenu>
                  <DropdownMenuTrigger
                    render={
                      <Button
                        size="icon-sm"
                        variant="ghost"
                        className="absolute top-1.5 right-1 opacity-60 group-hover:opacity-100 focus-visible:opacity-100 aria-expanded:opacity-100"
                      />
                    }
                  >
                    <MoreHorizontalIcon />
                    <span className="sr-only">Conversation actions</span>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end" className="w-44">
                    <DropdownMenuItem
                      onClick={() => {
                        setDraft(s.title);
                        setRenaming(s.id);
                      }}
                    >
                      <PencilIcon />
                      Rename
                    </DropdownMenuItem>
                    <DropdownMenuItem onClick={() => window.open(`/api/ai/sessions/${s.id}/export?format=md`, "_blank")}>
                      <DownloadIcon />
                      Export Markdown
                    </DropdownMenuItem>
                    <DropdownMenuItem onClick={() => window.open(`/api/ai/sessions/${s.id}/export?format=json`, "_blank")}>
                      <DownloadIcon />
                      Export JSON
                    </DropdownMenuItem>
                    <DropdownMenuSeparator />
                    <DropdownMenuItem variant="destructive" onClick={() => void remove(s.id)}>
                      <TrashIcon />
                      Delete
                    </DropdownMenuItem>
                  </DropdownMenuContent>
                </DropdownMenu>
              )}
            </li>
          ))}
        </ul>
      </div>
    </aside>
  );
}
