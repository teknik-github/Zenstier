"use client";

import { useActionState, useState } from "react";
import { useFormStatus } from "react-dom";
import Link from "next/link";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { updateAiSettingsAction, type AiSettingsState } from "@/app/_actions/ai";

function SaveButton() {
  const { pending } = useFormStatus();
  return (
    <Button type="submit" disabled={pending}>
      {pending ? "Saving…" : "Save AI settings"}
    </Button>
  );
}

export function AiSettingsCard({
  settings,
  defaultModel,
  endpointHost,
  allowedModels,
  usedThisMonth,
  canManage,
}: {
  settings: {
    model: string | null;
    monthlyTokenQuota: number | null;
    sessionRetentionDays: number | null;
    logAccess: boolean;
  };
  defaultModel: string;
  /** Host of AI_BASE_URL: where team data the assistant reads is sent. */
  endpointHost: string;
  allowedModels: string[];
  usedThisMonth: number;
  canManage: boolean;
}) {
  const [state, formAction] = useActionState<AiSettingsState, FormData>(updateAiSettingsAction, {});
  const [quotaOn, setQuotaOn] = useState(settings.monthlyTokenQuota !== null);
  const [retentionOn, setRetentionOn] = useState(settings.sessionRetentionDays !== null);
  const [logAccess, setLogAccess] = useState(settings.logAccess);

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">AI assistant</CardTitle>
      </CardHeader>
      <CardContent>
        <form action={formAction} className="space-y-5">
          <p className="text-sm text-muted-foreground">
            The model the assistant uses on this server&apos;s provider, a
            monthly token budget for the team, and how long conversations are
            kept. Whether its proposals need approval is part of the command
            approval policy above.{" "}
            <Link href="/dashboard/ai/usage" className="underline underline-offset-2">
              See usage
            </Link>
            .
          </p>
          <p className="rounded-md border px-3 py-2 text-sm">
            Provider endpoint: <code className="font-mono">{endpointHost}</code>
            <span className="block text-xs text-muted-foreground">
              Set by the server operator (AI_BASE_URL). Everything the assistant
              reads for this team is sent there: command output, inventory,
              audit entries, terminal recordings and, if log access is on,
              device logs.
            </span>
          </p>

          <div className="space-y-1.5">
            <label htmlFor="ai-model" className="block text-sm font-medium">
              Model
            </label>
            {allowedModels.length > 0 ? (
              <select
                id="ai-model"
                name="model"
                defaultValue={settings.model ?? ""}
                disabled={!canManage}
                className="h-8 w-72 rounded-lg border border-input bg-transparent px-2.5 text-sm outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 dark:bg-input/30"
              >
                <option value="">Server default ({defaultModel})</option>
                {allowedModels.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
            ) : (
              <Input
                id="ai-model"
                name="model"
                defaultValue={settings.model ?? ""}
                placeholder={defaultModel}
                maxLength={100}
                readOnly={!canManage}
                spellCheck={false}
                className="w-72 font-mono"
              />
            )}
            <p className="text-xs text-muted-foreground">
              Empty uses the server default. The provider must serve the model
              and, for tools, support function calling.
            </p>
          </div>

          <div className="space-y-2">
            <label className="flex items-center gap-2 text-sm font-medium">
              <Checkbox
                name="quotaEnabled"
                value="on"
                checked={quotaOn}
                onCheckedChange={(v) => setQuotaOn(v === true)}
                disabled={!canManage}
              />
              Monthly token quota
            </label>
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <Input
                name="monthlyTokenQuota"
                type="number"
                min={1000}
                step={1000}
                defaultValue={settings.monthlyTokenQuota ?? 2_000_000}
                disabled={!quotaOn || !canManage}
                aria-label="Tokens per month"
                className="w-36"
              />
              <span>tokens per calendar month (UTC)</span>
            </div>
            <p className="text-xs text-muted-foreground">
              {usedThisMonth.toLocaleString("en-US")} used so far this month.
              Requests are refused once it is spent.
            </p>
          </div>

          <div className="space-y-2">
            <label className="flex items-center gap-2 text-sm font-medium">
              <Checkbox
                name="retentionEnabled"
                value="on"
                checked={retentionOn}
                onCheckedChange={(v) => setRetentionOn(v === true)}
                disabled={!canManage}
              />
              Delete old conversations
            </label>
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <span>after</span>
              <Input
                name="sessionRetentionDays"
                type="number"
                min={1}
                max={3650}
                defaultValue={settings.sessionRetentionDays ?? 90}
                disabled={!retentionOn || !canManage}
                aria-label="Days to keep conversations"
                className="w-24"
              />
              <span>days without a new message</span>
            </div>
            <p className="text-xs text-muted-foreground">
              The audit log keeps what was asked and what was run either way.
            </p>
          </div>

          <div className="space-y-2">
            <label className="flex items-center gap-2 text-sm font-medium">
              <Checkbox
                name="logAccess"
                value="on"
                checked={logAccess}
                onCheckedChange={(v) => setLogAccess(v === true)}
                disabled={!canManage}
              />
              Let the assistant read device logs
            </label>
            <p className="text-xs text-muted-foreground">
              Offers the read_logs tool, which sends a fixed, read-only journal
              query to a device, in the console, Telegram, alert investigations
              and scheduled tasks. It only works for members who can read device
              logs themselves, and every read is audited. Logs can contain
              secrets, which then reach the AI provider.
            </p>
          </div>

          {canManage ? (
            <SaveButton />
          ) : (
            <p className="text-xs text-muted-foreground">Your role cannot change team settings.</p>
          )}
          {state.error && (
            <p role="alert" className="text-sm text-destructive">
              {state.error}
            </p>
          )}
          {state.ok && <p className="text-sm text-muted-foreground">Saved.</p>}
        </form>
      </CardContent>
    </Card>
  );
}
