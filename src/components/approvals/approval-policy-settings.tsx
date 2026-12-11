"use client";

import { useActionState, useState } from "react";
import { useFormStatus } from "react-dom";
import { Button } from "@/components/ui/button";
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
}

const MODE_LABELS: Record<ApprovalPolicyView["mode"], string> = {
  OFF: "Off",
  CONDITIONAL: "Risky commands and large fan-outs",
  ALL: "Every command",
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
  const [state, formAction] = useActionState<ApprovalActionState, FormData>(
    updateApprovalPolicyAction,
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
            command. Scheduled runs are not held, but members who cannot
            approve may not schedule a command this policy would hold.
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
              <label htmlFor="approval-patterns" className="text-sm font-medium">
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
          {state.ok && <p className="text-sm text-emerald-600">Saved.</p>}
        </form>
      </CardContent>
    </Card>
  );
}
