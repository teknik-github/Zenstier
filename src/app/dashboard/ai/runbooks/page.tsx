import Link from "next/link";
import { BookOpenIcon } from "lucide-react";
import { requirePermissionPage } from "@/server/modules/teams/context";
import { prisma } from "@/server/infrastructure/db/prisma";
import {
  getRunbookDetail,
  listDrafts,
  listRunbooks,
  RunbookError,
  scriptNames,
  userLabels,
} from "@/server/modules/ai/runbook.service";
import { changedFields, lineDiff } from "@/server/modules/ai/runbook-rules";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { DeleteRunbookButton, DraftReview, RunbookEditor, type ScriptOption } from "@/components/ai/runbook-library";

const day = (d: Date) => d.toISOString().slice(0, 10);

export default async function RunbooksPage({ searchParams }: PageProps<"/dashboard/ai/runbooks">) {
  const ctx = await requirePermissionPage("ai:use");
  const params = await searchParams;
  const q = typeof params.q === "string" ? params.q.slice(0, 100) : "";
  const selectedId = typeof params.id === "string" ? params.id.slice(0, 64) : null;
  const creating = params.new === "1";
  const editing = params.edit === "1";
  const canManage = ctx.can("ai:manage_runbooks");

  const [runbooks, drafts, scripts] = await Promise.all([
    listRunbooks(ctx.team.id, { query: q || undefined }),
    // Drafts are unreviewed model text: shown to the reviewers only.
    canManage ? listDrafts(ctx.team.id) : Promise.resolve([]),
    canManage
      ? prisma.script.findMany({ where: { teamId: ctx.team.id, archivedAt: null }, orderBy: { name: "asc" }, select: { id: true, name: true } })
      : Promise.resolve([]),
  ]);
  const scriptOptions: ScriptOption[] = scripts;

  let selected: Awaited<ReturnType<typeof getRunbookDetail>> | null = null;
  if (selectedId) {
    try {
      selected = await getRunbookDetail(ctx.team.id, selectedId);
    } catch (err) {
      if (!(err instanceof RunbookError)) throw err;
    }
  }

  const labels = await userLabels([
    ...(selected?.versions.flatMap((v) => [v.authorId, v.reviewerId]) ?? []),
    ...drafts.map((d) => d.proposedById),
  ]);
  const names = await scriptNames(ctx.team.id, [
    ...(selected?.scriptIds ?? []),
    ...drafts.flatMap((d) => [...d.scriptIds, ...(d.runbook?.scriptIds ?? [])]),
  ]);
  const scriptLabel = (ids: string[]) => ids.map((id) => names.get(id) ?? "(deleted script)");
  const who = (id: string | null) => (id ? (labels.get(id) ?? "a former member") : "unknown");

  return (
    <div className="flex flex-col gap-4 px-4 py-4 md:gap-6 md:py-6 lg:px-6">
      <p className="text-sm text-muted-foreground">
        Team procedures the assistant can search and read while it investigates. The assistant may draft new runbooks or
        changes, but only members who manage runbooks can accept them. Steps are text: running anything still takes a
        proposal and a person.
      </p>

      {canManage && drafts.length > 0 && (
        <Card className="border-amber-500/50">
          <CardHeader>
            <CardTitle className="text-base">Drafts waiting for review ({drafts.length})</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <p className="text-xs text-muted-foreground">
              Written by the assistant, possibly from device output. Read them as you would a stranger&apos;s
              contribution before accepting.
            </p>
            {drafts.map((d) => {
              const base = d.runbook;
              const changed = base ? changedFields(base, d) : [];
              return (
                <DraftReview
                  key={d.id}
                  draft={{
                    id: d.id,
                    title: d.title,
                    whenToUse: d.whenToUse,
                    steps: d.steps,
                    tags: d.tags,
                    scriptIds: d.scriptIds,
                    scriptNames: scriptLabel(d.scriptIds),
                    rationale: d.rationale,
                    proposedBy: who(d.proposedById),
                    channel: d.channel,
                    createdAt: day(d.createdAt),
                    runbookTitle: base?.title ?? null,
                    baseVersion: d.baseVersion,
                    currentVersion: base?.version ?? null,
                    changed,
                    stepsDiff: base && changed.includes("steps") ? lineDiff(base.steps, d.steps) : null,
                    previous: base
                      ? { title: base.title, whenToUse: base.whenToUse, tags: base.tags, scriptNames: scriptLabel(base.scriptIds) }
                      : null,
                  }}
                  scripts={scriptOptions}
                />
              );
            })}
          </CardContent>
        </Card>
      )}

      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <BookOpenIcon className="size-4" /> Runbooks ({runbooks.length})
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <form className="flex gap-2">
              <Input name="q" defaultValue={q} placeholder="Search runbooks" />
              <Button type="submit" variant="outline">
                Search
              </Button>
            </form>
            {canManage && (
              <Button size="sm" variant="outline" nativeButton={false} render={<Link href="/dashboard/ai/runbooks?new=1" />}>
                New runbook
              </Button>
            )}
            <ul className="space-y-1">
              {runbooks.length === 0 && <li className="text-sm text-muted-foreground">{q ? "No runbooks match." : "No runbooks yet."}</li>}
              {runbooks.map((r) => (
                <li key={r.id}>
                  <Link
                    href={`/dashboard/ai/runbooks?id=${r.id}${q ? `&q=${encodeURIComponent(q)}` : ""}`}
                    className={`block rounded-md px-2 py-1.5 text-sm hover:bg-muted ${r.id === selected?.id ? "bg-muted" : ""}`}
                  >
                    <span className="font-medium">{r.title}</span>{" "}
                    <span className="text-xs text-muted-foreground">v{r.version}</span>
                    {r.tags.length > 0 && <span className="ml-1 text-xs text-muted-foreground">· {r.tags.join(", ")}</span>}
                  </Link>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>

        <div className="space-y-4">
          {creating && canManage && (
            <Card>
              <CardHeader>
                <CardTitle className="text-base">New runbook</CardTitle>
              </CardHeader>
              <CardContent>
                <RunbookEditor mode={{ kind: "create" }} scripts={scriptOptions} />
              </CardContent>
            </Card>
          )}

          {selected && editing && canManage && (
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Edit runbook</CardTitle>
              </CardHeader>
              <CardContent>
                <RunbookEditor
                  mode={{ kind: "edit", id: selected.id, version: selected.version }}
                  scripts={scriptOptions}
                  initial={{
                    title: selected.title,
                    whenToUse: selected.whenToUse,
                    steps: selected.steps,
                    tags: selected.tags,
                    scriptIds: selected.scriptIds,
                  }}
                />
              </CardContent>
            </Card>
          )}

          {selected && !editing && (
            <Card>
              <CardHeader>
                <CardTitle className="flex flex-wrap items-center gap-2 text-base">
                  {selected.title} <Badge variant="outline">v{selected.version}</Badge>
                  {canManage && (
                    <span className="ml-auto flex gap-2">
                      <Button size="sm" variant="outline" nativeButton={false} render={<Link href={`/dashboard/ai/runbooks?id=${selected.id}&edit=1`} />}>
                        Edit
                      </Button>
                      <DeleteRunbookButton id={selected.id} />
                    </span>
                  )}
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-3 text-sm">
                <p>
                  <span className="font-medium">When to use:</span> {selected.whenToUse}
                </p>
                {selected.tags.length > 0 && (
                  <div className="flex flex-wrap gap-1">
                    {selected.tags.map((t) => (
                      <Badge key={t} variant="secondary">
                        {t}
                      </Badge>
                    ))}
                  </div>
                )}
                {selected.scriptIds.length > 0 && (
                  <p>
                    <span className="font-medium">Linked scripts:</span> {scriptLabel(selected.scriptIds).join(", ")}
                  </p>
                )}
                <pre className="overflow-auto rounded-md bg-muted p-3 text-xs break-words whitespace-pre-wrap">{selected.steps}</pre>
                <details>
                  <summary className="cursor-pointer font-medium">History ({selected.versions.length})</summary>
                  <ul className="mt-2 space-y-1.5">
                    {selected.versions.map((v) => (
                      <li key={v.id} className="text-xs text-muted-foreground">
                        <span className="font-medium text-foreground">v{v.version}</span> · {day(v.createdAt)} ·{" "}
                        {v.source === "ai"
                          ? `drafted by the assistant in ${who(v.authorId)}'s ${v.sessionId ? "session" : "conversation"}, accepted by ${who(v.reviewerId)}`
                          : `written by ${who(v.authorId)}`}
                        {v.changeNote ? ` · ${v.changeNote}` : ""}
                      </li>
                    ))}
                  </ul>
                </details>
              </CardContent>
            </Card>
          )}

          {!selected && !creating && (
            <p className="text-sm text-muted-foreground">
              {selectedId ? "That runbook was not found." : "Pick a runbook to read it."}
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
