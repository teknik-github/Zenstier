import { requirePermissionPage } from "@/server/modules/teams/context";
import { prisma } from "@/server/infrastructure/db/prisma";
import { listRules } from "@/server/modules/alerts/alert.service";
import { AlertManager, type RuleRow } from "@/components/alerts/alert-manager";
import { AiInvestigations, type InvestigationRow } from "@/components/alerts/ai-investigations";
import { listInvestigations } from "@/server/modules/ai/investigation.service";
import { userLabels } from "@/server/modules/ai/runbook.service";
import Link from "next/link";
import {
  creatorLabel,
  cronFns,
  listSuppressions,
  listWindows,
} from "@/server/modules/maintenance/maintenance.service";
import { formatUtc, openOccurrence } from "@/lib/maintenance";
import { SuppressionList } from "@/components/maintenance/maintenance-manager";

export default async function AlertsPage() {
  const ctx = await requirePermissionPage("device:read");

  // AI diagnoses are shared like the alert itself, with members who may use
  // the assistant; the session behind one stays private to its run-as member.
  const canSeeAi = ctx.can("ai:use");
  const [rules, team, investigations, windows, suppressions] = await Promise.all([
    listRules(ctx.team.id),
    prisma.team.findUniqueOrThrow({
      where: { id: ctx.team.id },
      select: {
        webhookUrl: true,
        telegramChatId: true,
        telegramBotToken: true,
      },
    }),
    canSeeAi ? listInvestigations(ctx.team.id) : Promise.resolve([]),
    listWindows(ctx.team.id),
    listSuppressions(ctx.team.id, 20),
  ]);
  // Windows silence alerts, so whoever reads alerts sees which are open,
  // who opened them and until when.
  const now = new Date();
  const silencing = windows.flatMap((w) => {
    const open = w.suppressAlerts ? openOccurrence(w, now, cronFns) : null;
    return open ? [{ id: w.id, name: w.name, until: open.end, by: creatorLabel(w), scope: w.scope }] : [];
  });
  const labels = await userLabels([...rules.map((r) => r.aiRunAsUserId), ...investigations.map((i) => i.runAsUserId)]);

  const rows: RuleRow[] = rules.map((r) => ({
    id: r.id,
    name: r.name,
    metric: r.metric,
    threshold: r.threshold,
    forMinutes: r.forMinutes,
    enabled: r.enabled,
    webhookUrl: r.webhookUrl,
    aiInvestigate: r.aiInvestigate,
    aiRunAs: r.aiRunAsUserId ? (labels.get(r.aiRunAsUserId) ?? "a former member") : null,
    firing: r.states.map((s) => ({
      name: s.device.name,
      value: s.lastValue,
      since: s.firedAt?.toISOString() ?? null,
    })),
  }));

  return (
    <div className="flex flex-col gap-4 px-4 py-4 md:gap-6 md:py-6 lg:px-6">
      <p className="text-sm text-muted-foreground">
        Thresholds on the metrics agents already report. Evaluated once a
        minute; a rule fires only once its condition has held continuously, and
        resolves on its own.
      </p>
      <AlertManager
        rules={rows}
        teamWebhook={team.webhookUrl}
        telegramChatId={team.telegramChatId}
        // Only ever a boolean: the token itself never reaches the browser.
        telegramConfigured={Boolean(team.telegramBotToken)}
        canManage={ctx.can("device:update")}
        canManageSettings={ctx.can("team:manage_settings")}
        canAutomate={ctx.can("ai:automate") && ctx.can("ai:use")}
      />
      {silencing.length > 0 && (
        <div role="status" className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-sm">
          <p className="font-medium">
            {silencing.length} maintenance window{silencing.length === 1 ? " is" : "s are"} holding back alerts
          </p>
          <ul className="mt-1 text-muted-foreground">
            {silencing.map((w) => (
              <li key={w.id}>
                {w.name} · {w.scope === "ALL" ? "all devices" : w.scope === "GROUPS" ? "some groups" : "some devices"} · opened by {w.by} · until {formatUtc(w.until)}
              </li>
            ))}
          </ul>
          <Link href="/dashboard/maintenance" className="text-xs underline underline-offset-2">
            Manage maintenance windows
          </Link>
        </div>
      )}
      {suppressions.length > 0 && (
        <SuppressionList
          suppressions={suppressions.map((s) => ({
            id: s.id,
            windowName: s.windowName,
            windowDeleted: s.windowId === null,
            ruleName: s.ruleName,
            metric: s.metric,
            deviceName: s.deviceName,
            count: s.count,
            firstAt: s.firstAt.toISOString(),
            lastAt: s.lastAt.toISOString(),
            detail: s.lastDetail,
          }))}
        />
      )}
      {canSeeAi && (
        <AiInvestigations
          items={investigations.map(
            (i): InvestigationRow => ({
              id: i.id,
              ruleName: i.ruleName,
              deviceName: i.deviceName,
              firedAt: i.firedAt.toISOString(),
              status: i.status,
              reason: i.reason,
              diagnosis: i.diagnosis,
              proposals: i.proposals,
              delivered: i.delivered,
              runAs: i.runAsUserId ? (labels.get(i.runAsUserId) ?? "a former member") : null,
              // Sessions are private: only the run-as member can open it and run its proposals.
              sessionId: i.runAsUserId === ctx.user.id ? i.sessionId : null,
            }),
          )}
        />
      )}
    </div>
  );
}
