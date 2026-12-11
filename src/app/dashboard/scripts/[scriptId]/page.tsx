import Link from "next/link";
import { notFound } from "next/navigation";
import { requirePermissionPage } from "@/server/modules/teams/context";
import {
  fromDbInterpreter,
  getScript,
  listRunTargets,
  runnableVersion,
  storedParams,
} from "@/server/modules/scripts/script.service";
import { envNameFor, formatDefault, type ScriptParam } from "@/lib/scripts";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { RunScriptDialog } from "@/components/scripts/run-script-dialog";
import { ScriptEditor } from "@/components/scripts/script-editor";
import { ScriptVersions } from "@/components/scripts/script-versions";
import { ArchiveScriptButton } from "@/components/scripts/archive-script-button";
import { ChevronLeftIcon } from "lucide-react";

function constraint(p: ScriptParam): string {
  switch (p.type) {
    case "string":
      return [p.pattern ? `/${p.pattern}/` : null, `≤ ${p.maxLength ?? 1024} chars`]
        .filter(Boolean)
        .join(" · ");
    case "enum":
      return p.options.join(" | ");
    default:
      return "";
  }
}

export default async function ScriptPage({
  params,
}: PageProps<"/dashboard/scripts/[scriptId]">) {
  const ctx = await requirePermissionPage("command:read");
  const { scriptId } = await params;

  // Team-scoped: another team's script id is a 404.
  const script = await getScript(ctx.team.id, scriptId);
  if (!script) notFound();

  const latest = script.versions[0];
  if (!latest) notFound();

  const canRun = ctx.can("command:execute") && !script.archivedAt;
  const canManage = ctx.can("script:manage");
  const targets = canRun ? await listRunTargets(ctx.team.id) : { devices: [], groups: [] };
  const runnable = runnableVersion(script, latest);
  const person = (u: { name: string | null; email: string } | null) =>
    u ? (u.name ?? u.email) : "deleted user";

  return (
    <div className="flex flex-col gap-4 px-4 py-4 md:gap-6 md:py-6 lg:px-6">
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" variant="ghost" render={<Link href="/dashboard/scripts" />}>
          <ChevronLeftIcon />
          Scripts
        </Button>
        <h2 className="font-mono text-lg font-medium">{script.name}</h2>
        <Badge variant="secondary">v{script.latestVersion}</Badge>
        <Badge variant="outline">{runnable.interpreter}</Badge>
        {script.archivedAt && <Badge variant="destructive">archived</Badge>}
        <div className="ml-auto flex items-center gap-2">
          {canManage && (
            <ArchiveScriptButton
              scriptId={script.id}
              name={script.name}
              archived={Boolean(script.archivedAt)}
            />
          )}
          {canRun && (
            <RunScriptDialog
              script={runnable}
              devices={targets.devices}
              groups={targets.groups}
              size="default"
            />
          )}
        </div>
      </div>
      {script.description && (
        <p className="text-sm text-muted-foreground">{script.description}</p>
      )}
      <p className="text-xs text-muted-foreground">
        Created by {person(script.createdBy)} on{" "}
        {script.createdAt.toISOString().slice(0, 10)} · v{latest.version} by{" "}
        {person(latest.author)} on {latest.createdAt.toISOString().slice(0, 10)}
      </p>

      <Tabs defaultValue="script">
        <TabsList>
          <TabsTrigger value="script">Script</TabsTrigger>
          {canManage && !script.archivedAt && <TabsTrigger value="edit">Edit</TabsTrigger>}
          <TabsTrigger value="versions">Versions ({script.versions.length})</TabsTrigger>
        </TabsList>

        <TabsContent value="script">
          <Card>
            <CardContent className="space-y-4 pt-6">
              <pre className="max-h-[32rem] overflow-auto rounded bg-muted p-3 font-mono text-xs">
                {latest.body}
              </pre>
              {runnable.parameters.length === 0 ? (
                <p className="text-sm text-muted-foreground">No parameters.</p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead className="text-left text-xs text-muted-foreground">
                      <tr>
                        <th className="py-2 pr-3 font-medium">Parameter</th>
                        <th className="py-2 pr-3 font-medium">Variable</th>
                        <th className="py-2 pr-3 font-medium">Type</th>
                        <th className="py-2 pr-3 font-medium">Default</th>
                        <th className="py-2 pr-3 font-medium">Constraint</th>
                        <th className="py-2 font-medium">Description</th>
                      </tr>
                    </thead>
                    <tbody>
                      {runnable.parameters.map((p) => (
                        <tr key={p.name} className="border-t">
                          <td className="py-2 pr-3 font-mono">
                            {p.name}
                            {p.required && <span className="text-destructive"> *</span>}
                          </td>
                          <td className="py-2 pr-3 font-mono text-xs">${envNameFor(p.name)}</td>
                          <td className="py-2 pr-3">{p.type}</td>
                          <td className="py-2 pr-3 font-mono text-xs">{formatDefault(p) ?? "—"}</td>
                          <td className="py-2 pr-3 font-mono text-xs">{constraint(p)}</td>
                          <td className="py-2 text-muted-foreground">{p.description ?? ""}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {canManage && !script.archivedAt && (
          <TabsContent value="edit">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Edit {script.name}</CardTitle>
              </CardHeader>
              <CardContent>
                <ScriptEditor
                  // baseVersion follows the page as it revalidates after a
                  // save; the form keeps what was typed, which is what saved.
                  initial={{
                    scriptId: script.id,
                    baseVersion: script.latestVersion,
                    name: script.name,
                    description: script.description,
                    interpreter: runnable.interpreter,
                    body: latest.body,
                    parameters: runnable.parameters,
                  }}
                />
              </CardContent>
            </Card>
          </TabsContent>
        )}

        <TabsContent value="versions">
          <Card>
            <CardContent className="pt-6">
              <ScriptVersions
                versions={script.versions.map((v) => ({
                  version: v.version,
                  body: v.body,
                  interpreter: fromDbInterpreter(v.interpreter),
                  parametersText: JSON.stringify(storedParams(v.parameters), null, 2),
                  author: person(v.author),
                  createdAt: v.createdAt.toISOString(),
                }))}
              />
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
