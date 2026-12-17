"use client";

import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

/** One entry as the agent sends it (src/lib/protocol.ts logEntrySchema). */
interface Entry {
  t?: string;
  p?: number;
  u?: string;
  i?: string;
  pid?: string;
  m: string;
}

interface QueryResult {
  source: string;
  entries: Entry[];
  files: { path: string; size: number; modified: string }[];
  truncated?: boolean;
  scan_limited?: boolean;
  scanned: number;
  notice?: string;
}

const PRIORITIES = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"];
const SINCE_OPTIONS = [
  ["15m", "Last 15 minutes"],
  ["1h", "Last hour"],
  ["6h", "Last 6 hours"],
  ["24h", "Last 24 hours"],
  ["7d", "Last 7 days"],
  ["", "Any time"],
  ["custom", "Custom…"],
] as const;
/** Live view keeps this many entries on screen. */
const MAX_LIVE_ENTRIES = 5000;

const selectClass =
  "h-8 rounded-lg border border-input bg-transparent px-2.5 text-sm outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 disabled:opacity-50 dark:bg-input/30";

function entryText(e: Entry) {
  const who = e.u || e.i;
  return [e.t, who ? `${who}${e.pid ? `[${e.pid}]` : ""}` : null, e.p !== undefined ? `<${PRIORITIES[e.p]}>` : null, e.m]
    .filter(Boolean)
    .join(" ");
}

function priorityClass(p: number | undefined) {
  if (p === undefined) return "";
  if (p <= 3) return "text-red-600 dark:text-red-400";
  if (p === 4) return "text-amber-600 dark:text-amber-400";
  return "";
}

export function DeviceLogs({
  deviceId,
  online,
  units,
}: {
  deviceId: string;
  online: boolean;
  /** Service units from the device's inventory, for suggestions. */
  units: string[];
}) {
  const [source, setSource] = useState<"journal" | "file">("journal");
  const [selectedUnits, setSelectedUnits] = useState<string[]>([]);
  const [unitDraft, setUnitDraft] = useState("");
  const [since, setSince] = useState("1h");
  const [customSince, setCustomSince] = useState("");
  const [priority, setPriority] = useState("");
  const [boot, setBoot] = useState("");
  const [kernel, setKernel] = useState(false);
  const [path, setPath] = useState("/var/log/syslog");
  const [files, setFiles] = useState<string[]>([]);
  const [filter, setFilter] = useState("");
  const [regex, setRegex] = useState(false);
  const [caseSensitive, setCaseSensitive] = useState(false);
  const [lines, setLines] = useState(200);

  const [entries, setEntries] = useState<Entry[]>([]);
  const [summary, setSummary] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [live, setLive] = useState(false);
  const followAbort = useRef<AbortController | null>(null);
  const outputRef = useRef<HTMLDivElement>(null);
  const stickToBottom = useRef(true);

  useEffect(() => () => followAbort.current?.abort(), []);
  useEffect(() => {
    const el = outputRef.current;
    if (el && stickToBottom.current) el.scrollTop = el.scrollHeight;
  }, [entries]);

  function addUnit(raw: string) {
    const u = raw.trim();
    if (!u || selectedUnits.includes(u) || selectedUnits.length >= 8) return;
    setSelectedUnits([...selectedUnits, u]);
    setUnitDraft("");
  }

  /** The request body; follow drops what a live view cannot use. */
  function buildRequest(follow: boolean): Record<string, unknown> {
    const common = {
      filter: filter.trim() || undefined,
      regex: filter.trim() && regex ? true : undefined,
      case_sensitive: filter.trim() && caseSensitive ? true : undefined,
      lines: follow ? Math.min(lines, 50) : lines,
    };
    if (source === "file") return { source: "file", path: path.trim(), ...common };
    const sinceValue = since === "custom" ? customSince.trim() : since;
    return {
      source: "journal",
      units: selectedUnits.length ? selectedUnits : undefined,
      since: follow ? undefined : sinceValue || undefined,
      priority: priority === "" ? undefined : Number(priority),
      boot: boot || undefined,
      kernel: kernel || undefined,
      ...common,
    };
  }

  async function post(body: Record<string, unknown>, follow = false, signal?: AbortSignal) {
    return fetch(`/api/logs/${encodeURIComponent(deviceId)}${follow ? "/follow" : ""}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal,
    });
  }

  async function errorText(res: Response) {
    const data = await res.json().catch(() => null);
    return (data && typeof data.error === "string" ? data.error : null) ?? `Request failed (${res.status})`;
  }

  async function runQuery() {
    setBusy(true);
    setError(null);
    try {
      const res = await post(buildRequest(false));
      if (!res.ok) {
        setError(await errorText(res));
        return;
      }
      const { result } = (await res.json()) as { result: QueryResult };
      stickToBottom.current = true;
      setEntries(result.entries);
      setSummary(
        [
          `${result.entries.length} entr${result.entries.length === 1 ? "y" : "ies"}`,
          result.truncated ? "more matched (raise the line limit or narrow the filter)" : null,
          result.scan_limited ? "scan stopped early; older matches may exist" : null,
          result.notice ? `device says: ${result.notice}` : null,
        ]
          .filter(Boolean)
          .join(" · "),
      );
    } catch {
      setError("Could not reach the server");
    } finally {
      setBusy(false);
    }
  }

  async function loadFiles() {
    setBusy(true);
    setError(null);
    try {
      const res = await post({ source: "files" });
      if (!res.ok) {
        setError(await errorText(res));
        return;
      }
      const { result } = (await res.json()) as { result: QueryResult };
      setFiles(result.files.map((f) => f.path));
      setSummary(`${result.files.length} log file${result.files.length === 1 ? "" : "s"} under /var/log${result.truncated ? " (list cut)" : ""}`);
    } catch {
      setError("Could not reach the server");
    } finally {
      setBusy(false);
    }
  }

  async function startFollow() {
    const abort = new AbortController();
    followAbort.current = abort;
    setError(null);
    setEntries([]);
    setSummary("Starting live view…");
    setLive(true);
    stickToBottom.current = true;
    let dropped = 0;
    try {
      const res = await post(buildRequest(true), true, abort.signal);
      if (!res.ok || !res.body) {
        setError(await errorText(res));
        return;
      }
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let nl: number;
        while ((nl = buffer.indexOf("\n")) >= 0) {
          const line = buffer.slice(0, nl);
          buffer = buffer.slice(nl + 1);
          if (!line.trim()) continue;
          const event = JSON.parse(line) as
            | { type: "started"; maxSec: number }
            | { type: "ready" }
            | { type: "lines"; entries: Entry[]; dropped: number }
            | { type: "end"; reason: string }
            | { type: "error"; message: string }
            | { type: "ping" };
          switch (event.type) {
            case "started":
              setSummary(`Waiting for the device… (a live view lasts at most ${Math.round(event.maxSec / 60)} minutes)`);
              break;
            case "ready":
              setSummary("Live");
              break;
            case "lines":
              dropped += event.dropped;
              setEntries((prev) => {
                const next = prev.concat(event.entries);
                return next.length > MAX_LIVE_ENTRIES ? next.slice(next.length - MAX_LIVE_ENTRIES) : next;
              });
              setSummary(`Live${dropped ? ` · ${dropped} entries dropped by the device's rate limit` : ""}`);
              break;
            case "end":
              setSummary(`Live view ended: ${event.reason}`);
              break;
            case "error":
              setError(event.message);
              setSummary(null);
              break;
          }
        }
      }
    } catch (err) {
      if ((err as Error).name !== "AbortError") setError("The live view was interrupted");
      else setSummary("Live view stopped");
    } finally {
      if (followAbort.current === abort) followAbort.current = null;
      setLive(false);
    }
  }

  function stopFollow() {
    followAbort.current?.abort();
  }

  function download() {
    const text = entries.map(entryText).join("\n") + "\n";
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `${deviceId}-logs-${new Date().toISOString().replace(/[:.]/g, "-")}.log`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const disabled = !online || busy || live;

  return (
    <div className="space-y-4">
      <p className="text-sm text-muted-foreground">
        Read the systemd journal or a file under /var/log. Reads are read-only
        and audited with their filters; the log content itself is never stored.
      </p>

      <div className="flex flex-wrap items-end gap-3">
        <div className="space-y-1.5">
          <Label htmlFor="logs-source">Source</Label>
          <select
            id="logs-source"
            className={selectClass}
            value={source}
            onChange={(e) => setSource(e.target.value as "journal" | "file")}
            disabled={live}
          >
            <option value="journal">Journal</option>
            <option value="file">File under /var/log</option>
          </select>
        </div>

        {source === "journal" ? (
          <>
            <div className="space-y-1.5">
              <Label htmlFor="logs-unit">Units</Label>
              <Input
                id="logs-unit"
                list="logs-unit-options"
                value={unitDraft}
                placeholder={selectedUnits.length ? "add another" : "all units"}
                onChange={(e) => setUnitDraft(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    addUnit(unitDraft);
                  }
                }}
                onBlur={() => addUnit(unitDraft)}
                disabled={live}
                spellCheck={false}
                className="w-56 font-mono"
              />
              <datalist id="logs-unit-options">
                {units.map((u) => (
                  <option key={u} value={u} />
                ))}
              </datalist>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="logs-since">Time range</Label>
              <select
                id="logs-since"
                className={selectClass}
                value={since}
                onChange={(e) => setSince(e.target.value)}
                disabled={live}
              >
                {SINCE_OPTIONS.map(([v, label]) => (
                  <option key={v} value={v}>
                    {label}
                  </option>
                ))}
              </select>
            </div>
            {since === "custom" && (
              <div className="space-y-1.5">
                <Label htmlFor="logs-custom-since">Since</Label>
                <Input
                  id="logs-custom-since"
                  value={customSince}
                  onChange={(e) => setCustomSince(e.target.value)}
                  placeholder="90m, 3d or 2026-12-01T08:00:00Z"
                  disabled={live}
                  className="w-60 font-mono"
                />
              </div>
            )}
            <div className="space-y-1.5">
              <Label htmlFor="logs-priority">Priority</Label>
              <select
                id="logs-priority"
                className={selectClass}
                value={priority}
                onChange={(e) => setPriority(e.target.value)}
                disabled={live}
              >
                <option value="">Any</option>
                {PRIORITIES.map((p, i) => (
                  <option key={p} value={i}>
                    {i} {p} and worse
                  </option>
                ))}
              </select>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="logs-boot">Boot</Label>
              <select
                id="logs-boot"
                className={selectClass}
                value={boot}
                onChange={(e) => setBoot(e.target.value)}
                disabled={live}
              >
                <option value="">Any boot</option>
                <option value="current">Current boot</option>
                <option value="previous">Previous boot</option>
              </select>
            </div>
            <label className="flex h-8 items-center gap-2 text-sm">
              <Checkbox checked={kernel} onCheckedChange={(v) => setKernel(v === true)} disabled={live} />
              Kernel only
            </label>
          </>
        ) : (
          <div className="space-y-1.5">
            <Label htmlFor="logs-path">File</Label>
            <div className="flex gap-2">
              <Input
                id="logs-path"
                list="logs-file-options"
                value={path}
                onChange={(e) => setPath(e.target.value)}
                disabled={live}
                spellCheck={false}
                className="w-80 font-mono"
              />
              <Button type="button" variant="outline" size="sm" onClick={loadFiles} disabled={disabled}>
                List files
              </Button>
            </div>
            <datalist id="logs-file-options">
              {files.map((f) => (
                <option key={f} value={f} />
              ))}
            </datalist>
          </div>
        )}
      </div>

      {source === "journal" && selectedUnits.length > 0 && (
        <div className="flex flex-wrap gap-2">
          {selectedUnits.map((u) => (
            <button
              key={u}
              type="button"
              onClick={() => setSelectedUnits(selectedUnits.filter((x) => x !== u))}
              disabled={live}
              className="rounded-md border px-2 py-0.5 font-mono text-xs hover:bg-muted"
              aria-label={`Remove ${u}`}
            >
              {u} ×
            </button>
          ))}
        </div>
      )}

      <div className="flex flex-wrap items-end gap-3">
        <div className="space-y-1.5">
          <Label htmlFor="logs-filter">Text filter</Label>
          <Input
            id="logs-filter"
            value={filter}
            maxLength={256}
            onChange={(e) => setFilter(e.target.value)}
            placeholder={regex ? "RE2 expression" : "text the line must contain"}
            disabled={live}
            spellCheck={false}
            className="w-72 font-mono"
          />
        </div>
        <label className="flex h-8 items-center gap-2 text-sm">
          <Checkbox checked={regex} onCheckedChange={(v) => setRegex(v === true)} disabled={live} />
          Regular expression
        </label>
        <label className="flex h-8 items-center gap-2 text-sm">
          <Checkbox checked={caseSensitive} onCheckedChange={(v) => setCaseSensitive(v === true)} disabled={live} />
          Match case
        </label>
        <div className="space-y-1.5">
          <Label htmlFor="logs-lines">Lines</Label>
          <Input
            id="logs-lines"
            type="number"
            min={1}
            max={2000}
            value={lines}
            onChange={(e) => setLines(Math.max(1, Math.min(2000, Number(e.target.value) || 1)))}
            disabled={live}
            className="w-24"
          />
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" onClick={runQuery} disabled={disabled}>
          {busy ? "Reading…" : "Query"}
        </Button>
        {live ? (
          <Button type="button" variant="destructive" onClick={stopFollow}>
            Stop live view
          </Button>
        ) : (
          <Button type="button" variant="outline" onClick={startFollow} disabled={disabled}>
            Follow live
          </Button>
        )}
        <Button type="button" variant="outline" onClick={download} disabled={entries.length === 0}>
          Download shown
        </Button>
        {!online && <span className="text-sm text-muted-foreground">The device is offline.</span>}
      </div>

      {error && (
        <p role="alert" className="text-sm text-destructive">
          {error}
        </p>
      )}
      {summary && <p className="text-xs text-muted-foreground">{summary}</p>}

      <div
        ref={outputRef}
        onScroll={(e) => {
          const el = e.currentTarget;
          stickToBottom.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
        }}
        className="max-h-[60vh] min-h-40 overflow-auto rounded-lg border bg-muted/30 p-3 font-mono text-xs leading-relaxed"
      >
        {entries.length === 0 ? (
          <p className="text-muted-foreground">No entries shown.</p>
        ) : (
          entries.map((e, i) => (
            <div key={i} className={`whitespace-pre-wrap break-all ${priorityClass(e.p)}`}>
              {e.t && <span className="text-muted-foreground">{e.t.replace("T", " ").slice(0, 23)} </span>}
              {(e.u || e.i) && (
                <span className="text-muted-foreground">
                  {e.u || e.i}
                  {e.pid ? `[${e.pid}]` : ""}:{" "}
                </span>
              )}
              {e.m}
            </div>
          ))
        )}
      </div>
    </div>
  );
}
