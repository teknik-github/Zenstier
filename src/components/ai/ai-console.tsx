"use client";

import * as React from "react";
import Link from "next/link";
import { BarChart3Icon, BrainIcon, CheckIcon, ChevronDownIcon, TrashIcon } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { getAiSessionAction, runAiProposalAction, dismissAiProposalAction } from "@/app/_actions/ai";
import { useEventStream } from "@/components/realtime/event-stream";
import type { DeviceRow } from "@/components/devices/device-manager";
import type { ConsoleGroup } from "@/components/console/command-console";
import type { AgentEvent } from "@/server/modules/ai/agent.service";
import type { ProposalView } from "@/server/modules/ai/proposal.service";
import { MemoryPanel } from "./memory-panel";
import { SessionList } from "./session-list";

/**
 * Reads an NDJSON stream of agent events.
 *
 * Module scope on purpose: the React Compiler treats values captured inside a
 * component as immutable, so the line buffer cannot live in the handler.
 */
async function readEvents(body: ReadableStream<Uint8Array>, onEvent: (e: AgentEvent) => void): Promise<void> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  const flush = (final: boolean) => {
    const lines = buffer.split("\n");
    buffer = final ? "" : (lines.pop() ?? "");
    for (const line of lines) {
      if (!line.trim()) continue;
      try {
        onEvent(JSON.parse(line) as AgentEvent);
      } catch {
        /* a torn line; the next read completes it */
      }
    }
  };
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    flush(false);
  }
  buffer += decoder.decode();
  flush(true);
}

/** Flags commands worth a second look before running them as root. */
function riskOf(command: string): string | null {
  const patterns: [RegExp, string][] = [
    [/\brm\s+-[a-z]*[rf]/, "deletes files recursively"],
    [/\b(reboot|shutdown|halt|poweroff)\b/, "restarts or powers off the host"],
    [/\bmkfs|dd\s+if=|>\s*\/dev\/[sn][dv]/, "writes directly to a disk"],
    [/\b(userdel|passwd|chpasswd)\b/, "changes user accounts"],
    [/\b(iptables|nft|ufw)\b.*\b(flush|-F|reset)\b/, "clears firewall rules"],
    [/\bcurl\b[^|]*\|\s*(ba)?sh|\bwget\b[^|]*\|\s*(ba)?sh/, "pipes a download into a shell"],
    [/\bsystemctl\s+(stop|disable|mask)\b/, "stops or disables a service"],
    [/:\(\)\s*\{.*\};:/, "looks like a fork bomb"],
  ];
  for (const [re, why] of patterns) if (re.test(command)) return why;
  return null;
}

interface RunRecord {
  commandId: string;
  deviceId: string;
  name: string;
}

interface ToolActivity {
  id: string;
  name: string;
  summary: string;
  state: "running" | "ok" | "failed";
  result?: string;
}

interface Entry {
  id: number;
  kind: "prompt" | "reply" | "note" | "run";
  text: string;
  tools?: ToolActivity[];
  /** reply: proposal numbers raised during this reply. */
  proposalIds?: number[];
  notices?: string[];
  usage?: { promptTokens: number; completionTokens: number; cachedTokens: number; toolCalls: number; rounds: number };
  pending?: boolean;
  /** run: which proposal was executed. */
  proposal?: number;
  command?: string;
  runs?: RunRecord[];
  error?: string;
  held?: boolean;
}

const BANNER = [
  "Zenstier AI console",
  "The assistant investigates with read-only tools and proposes commands; it never runs them.",
  "Type a question, or `help` for console commands.",
];

const HELP = [
  "  help                 show this message",
  "  clear                clear the scrollback (the conversation is kept)",
  "  new                  start a new conversation",
  "  targets              list selected devices",
  "  use <name|id>        select a single device",
  "  use all              select every online device",
  "  use group <name>     target a broadcast group (one publish, many devices)",
  "  use none             clear the selection",
  "  groups               list broadcast groups",
  "  run <n>              run proposal [n] on the selected devices",
  "  memory               open the assistant's memory",
  "",
  "  Up / Down            browse history",
  "  Ctrl+L               clear the scrollback",
  "  anything else        is asked of the assistant",
];

const TOOL_LABELS: Record<string, string> = {
  list_devices: "listing devices",
  get_device: "reading device",
  get_metrics: "reading metrics",
  get_inventory: "reading inventory",
  get_firewall: "reading firewall",
  list_host_access: "reading accounts and SSH keys",
  search_commands: "searching command history",
  get_command: "reading command output",
  list_alerts: "checking alerts",
  get_compliance: "checking compliance",
  search_audit: "searching the audit log",
  list_terminal_sessions: "listing terminal recordings",
  get_terminal_transcript: "reading a terminal recording",
  search_past_sessions: "searching past conversations",
  propose_command: "proposing a command",
  remember: "saving a note",
  list_vulnerabilities: "checking vulnerabilities",
};

export function AiConsole({
  devices,
  groups,
  canExecute,
  configured,
  endpointHost,
  model,
  initialSessionId,
}: {
  devices: DeviceRow[];
  groups: ConsoleGroup[];
  canExecute: boolean;
  configured: boolean;
  /** Where conversations, and the device data the tools read, are sent. */
  endpointHost: string | null;
  model: string;
  /** Open this conversation on load (?session=, e.g. from an AI investigation). */
  initialSessionId?: string | null;
}) {
  const { status: liveStatus, runs: liveRuns } = useEventStream();
  const [chosen, setChosen] = React.useState<string[] | null>(null);
  const [entries, setEntries] = React.useState<Entry[]>([]);
  const [input, setInput] = React.useState("");
  const [history, setHistory] = React.useState<string[]>([]);
  const [historyIndex, setHistoryIndex] = React.useState(-1);
  const [busy, setBusy] = React.useState(false);
  const [pickerOpen, setPickerOpen] = React.useState(false);
  const [sessionId, setSessionId] = React.useState<string | null>(null);
  const [sessionsKey, setSessionsKey] = React.useState(0);
  const [memoryOpen, setMemoryOpen] = React.useState(false);
  const [memoryKey, setMemoryKey] = React.useState(0);
  // Proposal number -> proposal, so `run 2` resolves without scanning.
  const [proposals, setProposals] = React.useState<Map<number, ProposalView>>(() => new Map());
  // When set, approved commands go out on the group's broadcast topic, and the
  // assistant is given that group's devices as context.
  const [broadcast, setBroadcast] = React.useState<ConsoleGroup | null>(null);

  const nextId = React.useRef(1);
  const nextProposal = React.useRef(1);
  const inputRef = React.useRef<HTMLInputElement>(null);
  const scrollRef = React.useRef<HTMLDivElement>(null);

  const statusOf = React.useCallback(
    (d: DeviceRow) => liveStatus[d.deviceId]?.status ?? d.status,
    [liveStatus],
  );
  const online = React.useMemo(() => devices.filter((d) => statusOf(d) === "ONLINE"), [devices, statusOf]);
  const groupMembers = React.useCallback(
    (groupId: string) => devices.filter((d) => d.groupId === groupId).map((d) => d.deviceId),
    [devices],
  );

  const selected = React.useMemo(() => {
    if (broadcast) return groupMembers(broadcast.id);
    return chosen ?? (online.length === 1 ? [online[0]!.deviceId] : []);
  }, [broadcast, chosen, online, groupMembers]);
  const setSelected = React.useCallback(
    (next: string[] | ((prev: string[]) => string[])) => {
      setChosen((prev) => {
        const current = prev ?? (online.length === 1 ? [online[0]!.deviceId] : []);
        return typeof next === "function" ? next(current) : next;
      });
    },
    [online],
  );

  React.useEffect(() => {
    inputRef.current?.focus();
  }, []);
  React.useEffect(() => {
    const el = scrollRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [entries, liveRuns]);

  const nameOf = React.useCallback(
    (deviceId: string) => devices.find((d) => d.deviceId === deviceId)?.name ?? deviceId,
    [devices],
  );

  const push = (entry: Omit<Entry, "id">) => setEntries((prev) => [...prev, { id: nextId.current++, ...entry }]);
  const note = (text: string) => push({ kind: "note", text });
  const patch = (id: number, fn: (e: Entry) => Entry) =>
    setEntries((prev) => prev.map((e) => (e.id === id ? fn(e) : e)));

  function registerProposal(p: ProposalView): number {
    const n = nextProposal.current++;
    setProposals((prev) => new Map(prev).set(n, p));
    return n;
  }

  function resetConversation() {
    setEntries([]);
    setProposals(new Map());
    nextProposal.current = 1;
  }

  function newConversation() {
    setSessionId(null);
    resetConversation();
    requestAnimationFrame(() => inputRef.current?.focus());
  }

  async function openSession(id: string) {
    if (busy) return;
    const r = await getAiSessionAction(id);
    if (!r.ok) {
      note(`  could not open the conversation: ${r.error}`);
      return;
    }
    resetConversation();
    setSessionId(id);
    const { messages } = r.detail;
    const pending = [...r.detail.proposals];
    const rebuilt: Entry[] = [];
    let reply: Entry | null = null;
    const numbered = new Map<number, ProposalView>();
    const closeReply = (until: string | null) => {
      if (!reply) return;
      // Proposals made before the next prompt belong to this reply.
      while (pending.length && (until === null || pending[0]!.createdAt <= until)) {
        const p = pending.shift()!;
        const n = nextProposal.current++;
        numbered.set(n, p);
        reply.proposalIds = [...(reply.proposalIds ?? []), n];
      }
      rebuilt.push(reply);
      reply = null;
    };
    for (const m of messages) {
      if (m.role === "USER") {
        closeReply(m.createdAt);
        rebuilt.push({ id: nextId.current++, kind: "prompt", text: m.content });
        continue;
      }
      reply ??= { id: nextId.current++, kind: "reply", text: "", tools: [] };
      if (m.role === "ASSISTANT") {
        if (m.content) reply.text = reply.text ? `${reply.text}\n\n${m.content}` : m.content;
        for (const c of m.toolCalls) {
          reply.tools = [...(reply.tools ?? []), { id: c.id, name: c.name, summary: c.name, state: "ok" }];
        }
      }
    }
    closeReply(null);
    setProposals(numbered);
    setEntries(rebuilt);
    if (r.detail.session.deviceIds.length && !broadcast) {
      const known = r.detail.session.deviceIds.filter((d) => devices.some((x) => x.deviceId === d));
      if (known.length) setSelected(known);
    }
  }

  const openedInitial = React.useRef(false);
  React.useEffect(() => {
    if (!initialSessionId || openedInitial.current) return;
    openedInitial.current = true;
    void openSession(initialSessionId);
    // Once, on load; openSession only reads state it resets itself.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialSessionId]);

  async function runProposal(n: number) {
    const proposal = proposals.get(n);
    if (!proposal) {
      note(`  no proposal [${n}]`);
      return;
    }
    if (!canExecute) {
      note("  permission denied: your role cannot run commands");
      return;
    }
    if (selected.length === 0) {
      note("  no target selected — use `use <name>` or the Targets picker");
      return;
    }

    const entryId = nextId.current++;
    setEntries((prev) => [...prev, { id: entryId, kind: "run", text: "", proposal: n, command: proposal.command }]);

    const result = await runAiProposalAction(
      proposal.id,
      broadcast ? [] : selected,
      broadcast ? { groupId: broadcast.id, broadcast: true } : {},
    );
    if (result.proposal) setProposals((prev) => new Map(prev).set(n, result.proposal!));
    patch(entryId, (e) => ({
      ...e,
      held: Boolean(result.approval),
      // Held commands run later, if at all; the Approvals page and the main
      // console follow them.
      error:
        result.error ??
        (result.approval
          ? `held for approval (${result.approval.reasons.join("; ")}): nothing has run yet. Another member can approve it under Approvals.`
          : undefined),
      runs: result.dispatched.map((d) => ({ commandId: d.commandId, deviceId: d.deviceId, name: nameOf(d.deviceId) })),
    }));
  }

  async function dismiss(n: number) {
    const proposal = proposals.get(n);
    if (!proposal) return;
    const r = await dismissAiProposalAction(proposal.id);
    if (r.ok) setProposals((prev) => new Map(prev).set(n, { ...proposal, status: "DISMISSED" }));
    else note(`  ${r.error}`);
  }

  async function ask(question: string) {
    push({ kind: "prompt", text: question });
    const replyId = nextId.current++;
    setEntries((prev) => [...prev, { id: replyId, kind: "reply", text: "", tools: [], pending: true }]);
    setBusy(true);

    try {
      const res = await fetch("/api/ai/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sessionId, message: question, deviceIds: selected }),
      });

      if (!res.ok || !res.body) {
        const text = await res.text().catch(() => "");
        const detail =
          res.status === 403
            ? "your role does not allow using the assistant"
            : res.status === 429
              ? "too many AI requests — try again shortly"
              : res.status === 402
                ? "this team has used its AI token quota for the month"
                : res.status === 404
                  ? "this conversation no longer exists — start a new one"
                  : text.slice(0, 200) || `the assistant is unavailable (${res.status})`;
        patch(replyId, (e) => ({ ...e, pending: false, error: detail }));
        return;
      }

      await readEvents(res.body, (ev) => {
        switch (ev.type) {
          case "session":
            setSessionId(ev.sessionId);
            if (ev.created) setSessionsKey((k) => k + 1);
            break;
          case "text":
            patch(replyId, (e) => ({ ...e, text: e.text + ev.delta }));
            break;
          case "tool_start":
            patch(replyId, (e) => ({
              ...e,
              tools: [...(e.tools ?? []), { id: ev.id, name: ev.name, summary: ev.summary, state: "running" }],
            }));
            break;
          case "tool_end":
            patch(replyId, (e) => ({
              ...e,
              tools: (e.tools ?? []).map((t) =>
                t.id === ev.id ? { ...t, state: ev.ok ? "ok" : "failed", result: ev.summary } : t,
              ),
            }));
            break;
          case "proposal": {
            const n = registerProposal(ev.proposal);
            patch(replyId, (e) => ({ ...e, proposalIds: [...(e.proposalIds ?? []), n] }));
            break;
          }
          case "memory":
            setMemoryKey((k) => k + 1);
            patch(replyId, (e) => ({
              ...e,
              notices: [
                ...(e.notices ?? []),
                ev.memory.status === "PROPOSED"
                  ? `proposed a team note for review: “${ev.memory.content}”`
                  : `saved to your memory: “${ev.memory.content}”`,
              ],
            }));
            break;
          case "notice":
            patch(replyId, (e) => ({ ...e, notices: [...(e.notices ?? []), ev.message] }));
            break;
          case "usage":
            patch(replyId, (e) => ({ ...e, usage: ev }));
            break;
          case "error":
            patch(replyId, (e) => ({ ...e, error: ev.message }));
            break;
          case "done":
            break;
        }
      });
      setSessionsKey((k) => k + 1);
    } catch {
      patch(replyId, (e) => ({ ...e, error: "lost connection to the assistant" }));
    } finally {
      patch(replyId, (e) => ({ ...e, pending: false }));
      setBusy(false);
      requestAnimationFrame(() => inputRef.current?.focus());
    }
  }

  async function submit(raw: string) {
    const line = raw.trim();
    if (!line) return;
    setHistory((prev) => [...prev, line]);
    setHistoryIndex(-1);
    setInput("");

    const [verb, ...args] = line.split(/\s+/);
    switch (verb) {
      case "help":
        push({ kind: "prompt", text: line });
        note(HELP.join("\n"));
        return;
      case "clear":
        setEntries([]);
        return;
      case "new":
        newConversation();
        return;
      case "memory":
        setMemoryOpen(true);
        return;
      case "targets":
        push({ kind: "prompt", text: line });
        note(
          broadcast
            ? `  broadcast -> ${broadcast.name} (${selected.length} device(s))`
            : selected.length
              ? selected.map((d) => `  ${nameOf(d)}  (${d})`).join("\n")
              : "  no devices selected",
        );
        return;
      case "groups":
        push({ kind: "prompt", text: line });
        note(groups.length ? groups.map((g) => `  ${g.name}  (${g.deviceCount} device(s))`).join("\n") : "  no groups defined");
        return;
      case "run": {
        push({ kind: "prompt", text: line });
        const n = Number(args[0]);
        if (!Number.isInteger(n)) {
          note("  usage: run <proposal number>");
          return;
        }
        await runProposal(n);
        return;
      }
      case "use": {
        push({ kind: "prompt", text: line });
        const arg = args.join(" ");
        if (args[0] === "group") {
          const wanted = args.slice(1).join(" ");
          const group = groups.find((g) => g.name.toLowerCase() === wanted.toLowerCase());
          if (!group) {
            note(`  no group named "${wanted}"`);
            return;
          }
          setBroadcast(group);
          setChosen([]);
          note(`  broadcasting to ${group.name} (${group.deviceCount} device(s))`);
          return;
        }
        if (arg === "all") {
          setBroadcast(null);
          setSelected(online.map((d) => d.deviceId));
          note(`  selected ${online.length} online device(s)`);
          return;
        }
        if (arg === "none") {
          setBroadcast(null);
          setSelected([]);
          note("  cleared the selection");
          return;
        }
        const match = devices.find((d) => d.deviceId === arg || d.name.toLowerCase() === arg.toLowerCase());
        if (!match) {
          note(`  no device matching "${arg}"`);
          return;
        }
        setBroadcast(null);
        setSelected([match.deviceId]);
        note(`  selected ${match.name}`);
        return;
      }
    }

    await ask(line);
  }

  function onKeyDown(e: React.KeyboardEvent<HTMLInputElement>) {
    if (e.key === "Enter") {
      e.preventDefault();
      if (busy) return;
      void submit(input);
      return;
    }
    if (e.key === "ArrowUp") {
      e.preventDefault();
      if (!history.length) return;
      const next = historyIndex < 0 ? history.length - 1 : Math.max(0, historyIndex - 1);
      setHistoryIndex(next);
      setInput(history[next] ?? "");
      return;
    }
    if (e.key === "ArrowDown") {
      e.preventDefault();
      if (historyIndex < 0) return;
      const next = historyIndex + 1;
      if (next >= history.length) {
        setHistoryIndex(-1);
        setInput("");
      } else {
        setHistoryIndex(next);
        setInput(history[next] ?? "");
      }
      return;
    }
    if (e.ctrlKey && e.key.toLowerCase() === "l") {
      e.preventDefault();
      setEntries([]);
    }
  }

  const prompt = broadcast
    ? `ai@${broadcast.name}`
    : selected.length === 0
      ? "ai"
      : selected.length === 1
        ? `ai:${nameOf(selected[0]!)}`
        : `ai:${selected.length} devices`;

  if (!configured) {
    return (
      <div className="overflow-hidden rounded-lg border bg-zinc-950 shadow-xs">
        <div className="flex items-center gap-2 border-b border-zinc-800 bg-zinc-900 px-3 py-2">
          <span className="size-3 rounded-full bg-red-500/80" />
          <span className="size-3 rounded-full bg-yellow-500/80" />
          <span className="size-3 rounded-full bg-green-500/80" />
          <span className="ml-2 font-mono text-xs text-zinc-400">not configured</span>
        </div>
        <pre className="overflow-x-auto p-4 font-mono text-[13px] leading-relaxed text-zinc-300">
{`No AI provider is configured.

Add to .env and restart. Any OpenAI-compatible endpoint works, and
AI_BASE_URL has no default: what the assistant reads (device output,
logs, terminal recordings) is sent there, so choose it deliberately.

  AI_BASE_URL=http://localhost:11434     # Ollama, stays on your network
  AI_API_KEY=any-non-empty-value
  AI_MODEL=llama3.1

  # or a hosted provider:
  # AI_BASE_URL=https://api.openai.com     AI_MODEL=gpt-4o-mini
  # AI_BASE_URL=https://api.deepseek.com   AI_MODEL=deepseek-chat`}
        </pre>
      </div>
    );
  }

  return (
    <div className="grid flex-1 gap-4 lg:grid-cols-[260px_minmax(0,1fr)]">
      <SessionList
        activeId={sessionId}
        refreshKey={sessionsKey}
        onOpen={(id) => void openSession(id)}
        onNew={newConversation}
        onDeleted={(id) => {
          if (id === sessionId) newConversation();
        }}
      />

      <div className="flex min-w-0 flex-col gap-4">
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => setPickerOpen((v) => !v)}>
            Targets
            <Badge variant="secondary">{selected.length}</Badge>
            <ChevronDownIcon className={pickerOpen ? "rotate-180 transition-transform" : "transition-transform"} />
          </Button>
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              setBroadcast(null);
              setSelected(online.map((d) => d.deviceId));
            }}
          >
            Select all online ({online.length})
          </Button>
          {(selected.length > 0 || broadcast) && (
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                setBroadcast(null);
                setSelected([]);
              }}
            >
              Clear
            </Button>
          )}
          <div className="ml-auto flex items-center gap-1">
            <Button variant="ghost" size="sm" onClick={() => setMemoryOpen(true)}>
              <BrainIcon />
              <span className="hidden sm:inline">Memory</span>
            </Button>
            <Button variant="ghost" size="sm" nativeButton={false} render={<Link href="/dashboard/ai/usage" />}>
              <BarChart3Icon />
              <span className="hidden sm:inline">Usage</span>
            </Button>
            <Button variant="ghost" size="sm" onClick={() => setEntries([])}>
              <TrashIcon />
              <span className="hidden sm:inline">Clear output</span>
            </Button>
          </div>
        </div>

        {pickerOpen && groups.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 rounded-lg border p-3">
            <span className="text-xs font-medium text-muted-foreground">Broadcast groups</span>
            {groups.map((group) => (
              <Button
                key={group.id}
                size="sm"
                variant={broadcast?.id === group.id ? "default" : "outline"}
                onClick={() => {
                  setBroadcast(broadcast?.id === group.id ? null : group);
                  setChosen([]);
                }}
              >
                {group.name}
                <Badge variant="secondary">{group.deviceCount}</Badge>
              </Button>
            ))}
          </div>
        )}

        {pickerOpen && (
          <div className="grid gap-2 rounded-lg border p-3 sm:grid-cols-2 xl:grid-cols-3">
            {devices.map((device) => {
              const isOnline = statusOf(device) === "ONLINE";
              const isSelected = selected.includes(device.deviceId);
              return (
                <button
                  key={device.deviceId}
                  type="button"
                  disabled={!isOnline}
                  onClick={() =>
                    setSelected((prev) =>
                      prev.includes(device.deviceId)
                        ? prev.filter((d) => d !== device.deviceId)
                        : [...prev, device.deviceId],
                    )
                  }
                  className={`flex items-center gap-3 rounded-md border p-2 text-left transition-colors ${
                    isSelected ? "border-primary bg-primary/5" : "hover:bg-accent/50"
                  } ${isOnline ? "" : "cursor-not-allowed opacity-50"}`}
                >
                  <span className={`size-2 shrink-0 rounded-full ${isOnline ? "bg-emerald-500" : "bg-muted-foreground/40"}`} />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-sm font-medium">{device.name}</span>
                    <span className="block truncate text-xs text-muted-foreground">{device.osName ?? device.deviceId}</span>
                  </span>
                  {isSelected && <CheckIcon className="size-4 text-primary" />}
                </button>
              );
            })}
          </div>
        )}

        <div
          className="flex flex-1 flex-col overflow-hidden rounded-lg border bg-zinc-950 shadow-xs"
          onMouseUp={() => {
            if (!window.getSelection()?.toString()) inputRef.current?.focus();
          }}
        >
          <div className="flex items-center gap-2 border-b border-zinc-800 bg-zinc-900 px-3 py-2">
            <span className="size-3 rounded-full bg-red-500/80" />
            <span className="size-3 rounded-full bg-yellow-500/80" />
            <span className="size-3 rounded-full bg-green-500/80" />
            <span className="ml-2 min-w-0 truncate font-mono text-xs text-zinc-400">
              <span title="Conversations and the data the assistant reads are sent to this endpoint">
                {model}@{endpointHost ?? "?"}
              </span>{" "}
              ·{" "}
              {broadcast
                ? `broadcast: ${broadcast.name} (${selected.length} devices)`
                : selected.length === 0
                  ? "no target"
                  : selected.map(nameOf).join(", ")}
            </span>
          </div>

          {/* Absolutely positioned so the output fills the height left down to
              the footer line and scrolls inside instead of growing the page. */}
          <div className="relative min-h-80 flex-1">
            <div ref={scrollRef} className="absolute inset-0 overflow-y-auto p-4 font-mono text-[13px] leading-relaxed text-zinc-100">
              {BANNER.map((line, i) => (
                <div key={`b${i}`} className="text-zinc-500">{line}</div>
              ))}
              <div className="mb-3" />

              {entries.map((entry) => {
                if (entry.kind === "prompt") {
                  return (
                    <div key={entry.id} className="mt-3 flex gap-2">
                      <span className="shrink-0 text-cyan-400">
                        {prompt}
                        <span className="text-zinc-500">&gt;</span>
                      </span>
                      <span className="min-w-0 break-all whitespace-pre-wrap">{entry.text}</span>
                    </div>
                  );
                }

                if (entry.kind === "note") {
                  return (
                    <pre key={entry.id} className="break-all whitespace-pre-wrap text-zinc-400">
                      {entry.text}
                    </pre>
                  );
                }

                if (entry.kind === "run") {
                  return (
                    <div key={entry.id} className="mt-1">
                      {entry.error && <div className={entry.held ? "text-amber-400" : "text-red-400"}>{entry.error}</div>}
                      {entry.runs?.map((r) => {
                        const live = liveRuns[r.commandId];
                        const text = live?.lines.map((l) => l.data).join("") ?? "";
                        const failed = live?.finished && (live.exitCode == null || live.exitCode !== 0);
                        return (
                          <div key={r.commandId} className="mt-1">
                            <div className="text-cyan-400">── {r.name}</div>
                            {text && <pre className="break-all whitespace-pre-wrap text-zinc-100">{text}</pre>}
                            {live?.finished ? (
                              <div className={failed ? "text-red-400" : "text-zinc-500"}>
                                exit {live.exitCode ?? "?"}
                                {live.durationMs != null ? ` · ${live.durationMs}ms` : ""}
                              </div>
                            ) : (
                              <div className="text-zinc-500">
                                <span className="animate-pulse">▍</span> running…
                              </div>
                            )}
                          </div>
                        );
                      })}
                      {!entry.runs && !entry.error && (
                        <div className="text-zinc-500">
                          <span className="animate-pulse">▍</span> dispatching…
                        </div>
                      )}
                    </div>
                  );
                }

                // reply
                const idle = entry.pending && !entry.text && !(entry.tools?.length) && !entry.error;
                return (
                  <div key={entry.id} className="mt-1">
                    {entry.tools?.map((t) => (
                      <div key={t.id} className="flex gap-2 text-xs text-zinc-500">
                        <span className={t.state === "failed" ? "text-red-400" : t.state === "running" ? "text-amber-400" : "text-zinc-600"}>
                          {t.state === "running" ? "…" : t.state === "failed" ? "✗" : "✓"}
                        </span>
                        <span className="min-w-0 break-all">
                          {TOOL_LABELS[t.name] ?? t.name}
                          <span className="text-zinc-600"> · {t.summary}</span>
                          {t.result && <span className="text-zinc-600"> → {t.result}</span>}
                        </span>
                      </div>
                    ))}
                    {idle && (
                      <div className="text-zinc-500">
                        <span className="animate-pulse">▍</span> thinking…
                      </div>
                    )}
                    {entry.text && (
                      <pre className="mt-1 break-words whitespace-pre-wrap text-zinc-200">
                        {entry.text.replace(/\n{3,}/g, "\n\n")}
                      </pre>
                    )}
                    {entry.notices?.map((n, i) => (
                      <div key={i} className="text-xs text-amber-500">! {n}</div>
                    ))}
                    {entry.error && <div className="text-red-400">error: {entry.error}</div>}

                    {entry.proposalIds?.map((n) => {
                      const p = proposals.get(n);
                      if (!p) return null;
                      const risk = riskOf(p.command);
                      const dismissed = p.status === "DISMISSED";
                      return (
                        <div key={n} className={`my-2 border-l-2 pl-3 ${dismissed ? "border-zinc-800 opacity-50" : "border-zinc-700"}`}>
                          <div className="flex flex-wrap items-baseline gap-2">
                            <span className="shrink-0 text-amber-400">[{n}]</span>
                            <code className="min-w-0 break-all whitespace-pre-wrap text-emerald-300">{p.command}</code>
                            {p.status !== "PROPOSED" && (
                              <span className="text-xs text-zinc-500">({p.status.toLowerCase()})</span>
                            )}
                          </div>
                          {p.rationale && <div className="mt-0.5 text-xs text-zinc-400">{p.rationale}</div>}
                          {p.deviceIds.length > 0 && (
                            <div className="mt-0.5 text-xs text-zinc-500">suggested for: {p.deviceIds.map(nameOf).join(", ")}</div>
                          )}
                          {risk && <div className="mt-1 text-amber-500">! this {risk} — read it before running</div>}
                          {!dismissed && (
                            <div className="mt-1 flex flex-wrap items-center gap-3">
                              <button
                                type="button"
                                disabled={!canExecute || selected.length === 0 || busy}
                                onClick={() => void runProposal(n)}
                                className="rounded border border-zinc-700 px-2 py-0.5 text-xs text-zinc-300 transition-colors hover:border-zinc-500 hover:text-zinc-100 disabled:cursor-not-allowed disabled:opacity-40"
                              >
                                ▷ run {n}
                              </button>
                              {p.status === "PROPOSED" && (
                                <button
                                  type="button"
                                  onClick={() => void dismiss(n)}
                                  className="text-xs text-zinc-500 underline-offset-2 hover:text-zinc-300 hover:underline"
                                >
                                  dismiss
                                </button>
                              )}
                              <span className="text-xs text-zinc-600">
                                or type <span className="text-zinc-400">run {n}</span>
                                {selected.length > 0 ? ` · on ${broadcast ? broadcast.name : `${selected.length} selected`}` : " · select a target first"}
                              </span>
                            </div>
                          )}
                        </div>
                      );
                    })}

                    {entry.usage && (
                      <div className="mt-1 text-[11px] text-zinc-600">
                        {entry.usage.rounds} round{entry.usage.rounds === 1 ? "" : "s"} · {entry.usage.toolCalls} tool call
                        {entry.usage.toolCalls === 1 ? "" : "s"} · {entry.usage.promptTokens + entry.usage.completionTokens} tokens
                        {entry.usage.promptTokens > 0 ? ` (${Math.round((entry.usage.cachedTokens / entry.usage.promptTokens) * 100)}% cached)` : ""}
                      </div>
                    )}
                  </div>
                );
              })}

              <div className="mt-3 flex gap-2">
                <label htmlFor="ai-input" className="shrink-0 text-cyan-400">
                  {prompt}
                  <span className="text-zinc-500">&gt;</span>
                </label>
                <input
                  id="ai-input"
                  ref={inputRef}
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  onKeyDown={onKeyDown}
                  readOnly={busy}
                  autoComplete="off"
                  autoCapitalize="off"
                  autoCorrect="off"
                  spellCheck={false}
                  aria-label="Ask the assistant"
                  className="min-w-0 flex-1 bg-transparent font-mono text-[13px] text-zinc-100 caret-cyan-400 outline-none placeholder:text-zinc-600"
                  placeholder={busy ? "working…" : ""}
                />
              </div>
            </div>
          </div>
        </div>

        <p className="text-xs text-muted-foreground">
          <kbd className="rounded border px-1">↑</kbd> <kbd className="rounded border px-1">↓</kbd> history ·{" "}
          <kbd className="rounded border px-1">run n</kbd> run a proposal ·{" "}
          <kbd className="rounded border px-1">help</kbd> for console commands. Tools only read; everything they
          return is treated as untrusted data. Running a proposal goes through your permissions and the team&apos;s
          approval policy.
        </p>
      </div>

      <MemoryPanel open={memoryOpen} onOpenChange={setMemoryOpen} refreshKey={memoryKey} />
    </div>
  );
}
