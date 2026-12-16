import Link from "next/link";
import { SparklesIcon } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export interface InvestigationRow {
  id: string;
  ruleName: string;
  deviceName: string;
  firedAt: string;
  status: string;
  reason: string | null;
  diagnosis: string;
  proposals: number;
  delivered: boolean;
  runAs: string | null;
  /** Set only for the run-as member, who alone can open the session. */
  sessionId: string | null;
}

const STATUS_VARIANT: Record<string, "default" | "secondary" | "destructive" | "outline"> = {
  SUCCEEDED: "default",
  RUNNING: "secondary",
  QUEUED: "secondary",
  SKIPPED: "outline",
  FAILED: "destructive",
};

function when(iso: string) {
  return new Date(iso).toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

export function AiInvestigations({ items }: { items: InvestigationRow[] }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <SparklesIcon className="size-4" /> AI investigations
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-2">
        <p className="text-xs text-muted-foreground">
          Rules with &ldquo;Investigate with AI&rdquo; get one read-only investigation per firing, with the permissions of
          the member who turned it on. Diagnoses are AI-generated and can be wrong: verify before acting. Proposed commands
          never run on their own; the run-as member reviews them in the AI console.
        </p>
        {items.length === 0 ? (
          <p className="text-sm text-muted-foreground">No investigations yet.</p>
        ) : (
          items.map((i) => (
            <details key={i.id} id={`investigation-${i.id}`} className="rounded-lg border p-3 target:border-primary">
              <summary className="flex cursor-pointer flex-wrap items-center gap-2 text-sm">
                <Badge variant={STATUS_VARIANT[i.status] ?? "outline"}>{i.status.toLowerCase()}</Badge>
                <span className="font-medium">{i.ruleName}</span>
                <span className="text-muted-foreground">on {i.deviceName}</span>
                <span className="text-xs text-muted-foreground">{when(i.firedAt)}</span>
                {i.proposals > 0 && <Badge variant="outline">{i.proposals} proposed, not run</Badge>}
                {i.delivered && <Badge variant="outline">sent</Badge>}
              </summary>
              <div className="mt-3 space-y-2 text-sm">
                {i.reason && <p className="text-muted-foreground">{i.reason}</p>}
                {i.diagnosis && (
                  <>
                    <p className="text-xs font-medium text-amber-700 dark:text-amber-400">
                      AI diagnosis. Generated from device data that may itself be untrusted; verify before acting.
                    </p>
                    <pre className="max-h-96 overflow-auto rounded-md bg-muted p-3 text-xs break-words whitespace-pre-wrap">
                      {i.diagnosis}
                    </pre>
                  </>
                )}
                <p className="text-xs text-muted-foreground">
                  Ran as {i.runAs ?? "nobody"}
                  {i.sessionId && (
                    <>
                      {" · "}
                      <Link href={`/dashboard/ai?session=${encodeURIComponent(i.sessionId)}`} className="underline underline-offset-2">
                        Open in AI console
                      </Link>
                    </>
                  )}
                </p>
              </div>
            </details>
          ))
        )}
      </CardContent>
    </Card>
  );
}
