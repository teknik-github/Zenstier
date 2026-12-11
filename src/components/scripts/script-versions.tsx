"use client";

import * as React from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { diffLines, type DiffLine } from "@/lib/scripts";

export interface VersionRow {
  version: number;
  body: string;
  interpreter: string;
  /** Pretty-printed definitions, for display and diffing. */
  parametersText: string;
  author: string;
  createdAt: string;
}

function DiffView({ lines }: { lines: DiffLine[] }) {
  return (
    <pre className="max-h-[32rem] overflow-auto rounded bg-muted p-2 font-mono text-xs">
      {lines.map((l, i) => (
        <div
          key={i}
          className={
            l.kind === "add"
              ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
              : l.kind === "del"
                ? "bg-red-500/15 text-red-700 line-through decoration-red-500/40 dark:text-red-300"
                : ""
          }
        >
          <span className="inline-block w-4 select-none text-muted-foreground">
            {l.kind === "add" ? "+" : l.kind === "del" ? "-" : " "}
          </span>
          {l.text || " "}
        </div>
      ))}
    </pre>
  );
}

/** Version list with a viewer and a diff against the previous version. */
export function ScriptVersions({ versions }: { versions: VersionRow[] }) {
  const [selected, setSelected] = React.useState(versions[0]?.version ?? 1);
  const [mode, setMode] = React.useState<"view" | "diff">("view");

  const index = versions.findIndex((v) => v.version === selected);
  const current = versions[index];
  // Newest first, so the previous version is the next entry.
  const previous = index >= 0 ? versions[index + 1] : undefined;
  if (!current) return null;

  const bodyDiff = previous ? diffLines(previous.body, current.body) : [];
  const paramDiff = previous ? diffLines(previous.parametersText, current.parametersText) : [];
  const paramsChanged = paramDiff.some((l) => l.kind !== "same");
  const interpreterChanged = previous && previous.interpreter !== current.interpreter;

  return (
    <div className="grid gap-4 md:grid-cols-[14rem_minmax(0,1fr)]">
      <ol className="space-y-1">
        {versions.map((v) => (
          <li key={v.version}>
            <button
              type="button"
              onClick={() => setSelected(v.version)}
              className={`w-full rounded-md border p-2 text-left text-sm transition-colors ${
                v.version === selected ? "border-primary bg-primary/5" : "hover:bg-accent/50"
              }`}
            >
              <span className="flex items-center gap-2 font-medium">
                v{v.version}
                {v === versions[0] && <Badge variant="secondary">latest</Badge>}
              </span>
              <span className="block truncate text-xs text-muted-foreground">
                {v.createdAt.replace("T", " ").slice(0, 16)} UTC · {v.author}
              </span>
            </button>
          </li>
        ))}
      </ol>

      <div className="min-w-0 space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-medium">v{current.version}</span>
          <Badge variant="outline">{current.interpreter}</Badge>
          <div className="ml-auto flex gap-1">
            <Button size="sm" variant={mode === "view" ? "default" : "outline"} onClick={() => setMode("view")}>
              View
            </Button>
            <Button
              size="sm"
              variant={mode === "diff" ? "default" : "outline"}
              disabled={!previous}
              onClick={() => setMode("diff")}
            >
              Diff with v{previous?.version ?? "–"}
            </Button>
          </div>
        </div>

        {mode === "diff" && previous ? (
          <>
            {interpreterChanged && (
              <p className="text-xs text-muted-foreground">
                Interpreter: {previous.interpreter} → {current.interpreter}
              </p>
            )}
            <DiffView lines={bodyDiff} />
            {paramsChanged ? (
              <>
                <p className="text-xs font-medium text-muted-foreground">Parameters</p>
                <DiffView lines={paramDiff} />
              </>
            ) : (
              <p className="text-xs text-muted-foreground">Parameters unchanged.</p>
            )}
          </>
        ) : (
          <>
            <pre className="max-h-[32rem] overflow-auto rounded bg-muted p-2 font-mono text-xs">
              {current.body}
            </pre>
            <p className="text-xs font-medium text-muted-foreground">Parameters</p>
            <pre className="max-h-64 overflow-auto rounded bg-muted p-2 font-mono text-xs">
              {current.parametersText}
            </pre>
          </>
        )}
      </div>
    </div>
  );
}
