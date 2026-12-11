import Link from "next/link";
import { requirePermissionPage } from "@/server/modules/teams/context";
import {
  listRunTargets,
  listScripts,
  runnableVersion,
} from "@/server/modules/scripts/script.service";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { RunScriptDialog } from "@/components/scripts/run-script-dialog";
import { PlusIcon } from "lucide-react";

export default async function ScriptsPage({
  searchParams,
}: PageProps<"/dashboard/scripts">) {
  const ctx = await requirePermissionPage("command:read");
  const params = await searchParams;
  const showArchived = params.archived === "1";
  const canRun = ctx.can("command:execute");
  const canManage = ctx.can("script:manage");

  const [scripts, targets] = await Promise.all([
    listScripts(ctx.team.id, { includeArchived: showArchived }),
    canRun ? listRunTargets(ctx.team.id) : { devices: [], groups: [] },
  ]);

  return (
    <div className="flex flex-col gap-4 px-4 py-4 md:gap-6 md:py-6 lg:px-6">
      <div className="flex flex-wrap items-center gap-3">
        <p className="text-sm text-muted-foreground">
          Saved, versioned scripts. Values are passed as <code>ZS_*</code>{" "}
          environment variables, and every run records the exact version it
          used. Also available as <code>run &lt;name&gt; key=value</code> in
          the console and <code>POST /api/v1/scripts/&#123;id&#125;/run</code>.
        </p>
        <div className="ml-auto flex items-center gap-2">
          <Button
            size="sm"
            variant="ghost"
            render={<Link href={showArchived ? "/dashboard/scripts" : "/dashboard/scripts?archived=1"} />}
          >
            {showArchived ? "Hide archived" : "Show archived"}
          </Button>
          {canManage && (
            <Button size="sm" render={<Link href="/dashboard/scripts/new" />}>
              <PlusIcon />
              New script
            </Button>
          )}
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Scripts ({scripts.length})</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          {scripts.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              No scripts yet.
              {canManage
                ? " Save a command you run often, with parameters for the parts that change."
                : " Someone with the Manage scripts permission can add them."}
            </p>
          ) : (
            scripts.map((s) => {
              const latest = s.versions[0];
              const paramCount = Array.isArray(latest?.parameters) ? latest.parameters.length : 0;
              const author = latest?.author?.name ?? latest?.author?.email ?? "deleted user";
              return (
                <div key={s.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg border p-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <Link href={`/dashboard/scripts/${s.id}`} className="font-mono font-medium hover:underline">
                        {s.name}
                      </Link>
                      <Badge variant="secondary">v{s.latestVersion}</Badge>
                      {latest && <Badge variant="outline">{latest.interpreter.toLowerCase()}</Badge>}
                      {paramCount > 0 && (
                        <Badge variant="outline">
                          {paramCount} parameter{paramCount === 1 ? "" : "s"}
                        </Badge>
                      )}
                      {s.archivedAt && <Badge variant="destructive">archived</Badge>}
                    </div>
                    {s.description && (
                      <p className="mt-1 truncate text-sm text-muted-foreground">{s.description}</p>
                    )}
                    <p className="mt-1 text-xs text-muted-foreground">
                      updated {s.updatedAt.toISOString().replace("T", " ").slice(0, 16)} UTC · v
                      {s.latestVersion} by {author}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <Button size="sm" variant="outline" render={<Link href={`/dashboard/scripts/${s.id}`} />}>
                      Open
                    </Button>
                    {canRun && latest && !s.archivedAt && (
                      <RunScriptDialog
                        script={runnableVersion(s, latest)}
                        devices={targets.devices}
                        groups={targets.groups}
                      />
                    )}
                  </div>
                </div>
              );
            })
          )}
        </CardContent>
      </Card>
    </div>
  );
}
