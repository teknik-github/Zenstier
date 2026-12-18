"use client";

import { useStepUp } from "@/components/security/step-up";
import { useActionState, useState } from "react";
import { useFormStatus } from "react-dom";
import Link from "next/link";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  updateApprovalPolicyAction,
  type ApprovalActionState,
} from "@/app/_actions/approvals";

export interface ApprovalPolicyView {
  mode: "OFF" | "CONDITIONAL" | "ALL";
  patterns: string[];
  deviceThreshold: number | null;
  ttlMinutes: number;
  requireForTerminal: boolean;
  requireForFilePush: boolean;
  requireForAiProposals: boolean;
}

const MODE_LABELS: Record<ApprovalPolicyView["mode"], string> = {
  OFF: "Off",
  CONDITIONAL: "Risky commands, terminals and file pushes",
  ALL: "Every command and action",
};

const SUGGESTED_PATTERNS = [
  "rm -rf *",
  "mkfs*",
  "dd if=*",
  "shutdown*",
  "reboot*",
  "poweroff*",
  "userdel *",
  "passwd *",
].join("\n");

function PolicyResult({ state }: { state: ApprovalActionState }) {
  const r = state.policy;
  if (!state.ok || !r) return null;
  if (r.status === "unchanged") {
    return <p className="text-sm text-muted-foreground">Nothing changed.</p>;
  }
  if (r.status === "pending") {
    return (
      <div role="status" className="space-y-1 text-sm">
        <p className="font-medium text-amber-600 dark:text-amber-400">
          Not applied yet: this change weakens the policy, so another member
          who can both manage settings and approve must approve it.
        </p>
        <ul className="list-inside list-disc text-xs text-muted-foreground">
          {r.weakenings.map((w) => (
            <li key={w}>{w}</li>
          ))}
        </ul>
        <Link
          href={`/dashboard/approvals#request-${r.requestId}`}
          className="underline underline-offset-2"
        >
          View the request
        </Link>
      </div>
    );
  }
  return (
    <div role="status" className="space-y-1 text-sm">
      <p className="text-emerald-600">Saved.</p>
      {r.unreviewed && (
        <p className="text-amber-600 dark:text-amber-400">
          This change weakens the policy and was applied without a second
          approver because none exists. It is recorded in the audit log.
        </p>
      )}
      {r.pausedSchedules > 0 && (
        <p className="text-amber-600 dark:text-amber-400">
          {r.pausedSchedules} schedule{r.pausedSchedules === 1 ? " was" : "s were"} paused:
          the new policy would hold {r.pausedSchedules === 1 ? "its" : "their"} command, and{" "}
          {r.pausedSchedules === 1 ? "its creator" : "their creators"} cannot approve.{" "}
          <Link href="/dashboard/schedules" className="underline underline-offset-2">
            Review schedules
          </Link>
        </p>
      )}
    </div>
  );
}

function SaveButton() {
  const { pending } = useFormStatus();
  return (
    <Button type="submit" disabled={pending}>
      {pending ? "Saving…" : "Save policy"}
    </Button>
  );
}

export function ApprovalPolicySettings({
  policy,
  approverCount,
  canManage,
}: {
  policy: ApprovalPolicyView;
  /** Members holding command:approve. */
  approverCount: number;
  canManage: boolean;
}) {
  const withStepUp = useStepUp();
  const [state, formAction] = useActionState<ApprovalActionState, FormData>(
    (prev, formData) => withStepUp(() => updateApprovalPolicyAction(prev, formData)),
    {},
  );
  const [mode, setMode] = useState<ApprovalPolicyView["mode"]>(policy.mode);

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Command approval</CardTitle>
      </CardHeader>
      <CardContent>
        <form action={formAction} className="space-y-4">
          <p className="text-sm text-muted-foreground">
            Hold commands until a second member with <em>Approve commands</em>{" "}
            signs off, so one compromised account cannot run root commands
            across the fleet alone. The requester can never approve their own
            command. Terminals, file transfers and agent updates are held the
            same way. Scheduled runs are not held, but members who cannot
            approve may not schedule a command this policy would hold, and
            tightening the policy pauses such schedules. Weakening the policy
            needs a second member who can both manage settings and approve.
          </p>

          <div className="flex flex-wrap items-center gap-3">
            <Select
              name="mode"
              value={mode}
              items={MODE_LABELS}
              onValueChange={(v) => v && setMode(v as ApprovalPolicyView["mode"])}
              disabled={!canManage}
            >
              <SelectTrigger className="w-72" size="sm" aria-label="Approval mode">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {(Object.keys(MODE_LABELS) as ApprovalPolicyView["mode"][]).map((m) => (
                  <SelectItem key={m} value={m}>
                    {MODE_LABELS[m]}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            {mode !== "OFF" && approverCount < 2 && (
              <span className="text-xs text-amber-600">
                Only {approverCount} member{approverCount === 1 ? "" : "s"} can
                approve. Held commands need an approver other than the
                requester.
              </span>
            )}
          </div>

          {/* Kept mounted when hidden so the values survive a mode switch. */}
          <div className={mode === "CONDITIONAL" ? "space-y-4" : "hidden"}>
            <div className="space-y-1.5">
              <label htmlFor="approval-patterns" className="block text-sm font-medium">
                Risky patterns
              </label>
              <textarea
                id="approval-patterns"
                name="patterns"
                defaultValue={policy.patterns.join("\n")}
                placeholder={SUGGESTED_PATTERNS}
                readOnly={!canManage}
                rows={6}
                spellCheck={false}
                className="w-full max-w-xl rounded-lg border border-input bg-transparent px-2.5 py-1.5 font-mono text-sm outline-none placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 read-only:opacity-70 dark:bg-input/30"
              />
              <p className="text-xs text-muted-foreground">
                One per line, matched anywhere in the command and ignoring
                case. <code>*</code> matches any text, <code>?</code> one
                character. This is a tripwire, not a sandbox: a determined user
                can disguise a command, so pick <em>Every command</em> when you
                need a guarantee.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <label htmlFor="approval-threshold" className="text-sm">
                Also hold commands that target more than
              </label>
              <Input
                id="approval-threshold"
                name="deviceThreshold"
                type="number"
                min={1}
                defaultValue={policy.deviceThreshold ?? ""}
                placeholder="—"
                readOnly={!canManage}
                className="w-24"
              />
              <span className="text-sm">devices. Leave empty to ignore fan-out.</span>
            </div>
            <div className="space-y-2">
              <label className="flex items-center gap-2 text-sm">
                <Checkbox
                  name="requireForTerminal"
                  value="on"
                  defaultChecked={policy.requireForTerminal}
                  disabled={!canManage}
                />
                Hold terminal sessions: approval lets the requester open one shell
              </label>
              <label className="flex items-center gap-2 text-sm">
                <Checkbox
                  name="requireForFilePush"
                  value="on"
                  defaultChecked={policy.requireForFilePush}
                  disabled={!canManage}
                />
                Hold file pushes: the upload waits on the server until approved
              </label>
              <p className="text-xs text-muted-foreground">
                File pulls and agent updates are only held under{" "}
                <em>Every command and action</em>.
              </p>
            </div>
          </div>

          {/* Applies in every mode, so it stays outside the CONDITIONAL block. */}
          <div className={mode === "ALL" ? "hidden" : "space-y-1"}>
            <label className="flex items-center gap-2 text-sm">
              <Checkbox
                name="requireForAiProposals"
                value="on"
                defaultChecked={policy.requireForAiProposals}
                disabled={!canManage}
              />
              Hold commands proposed by the AI assistant, even when the mode is off
            </label>
            <p className="text-xs text-muted-foreground">
              The assistant reads device output, which a compromised host can
              use to steer it. With this on, running one of its proposals
              always waits for a second member.
            </p>
          </div>

          {mode !== "OFF" && (
            <div className="flex flex-wrap items-center gap-2">
              <label htmlFor="approval-ttl" className="text-sm">
                Requests expire after
              </label>
              <Input
                id="approval-ttl"
                name="ttlMinutes"
                type="number"
                min={5}
                max={1440}
                defaultValue={policy.ttlMinutes}
                readOnly={!canManage}
                className="w-24"
              />
              <span className="text-sm">minutes.</span>
            </div>
          )}
          {mode === "OFF" && (
            <input type="hidden" name="ttlMinutes" value={policy.ttlMinutes} />
          )}

          {canManage ? (
            <SaveButton />
          ) : (
            <p className="text-xs text-muted-foreground">
              Your role cannot change team settings.
            </p>
          )}
          {state.error && <p className="text-sm text-destructive">{state.error}</p>}
          <PolicyResult state={state} />
        </form>
      </CardContent>
    </Card>
  );
}
