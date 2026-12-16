import { requirePermissionPage } from "@/server/modules/teams/context";
import { prisma } from "@/server/infrastructure/db/prisma";
import { isAiConfigured } from "@/server/config/env";
import { listTasks } from "@/server/modules/ai/task.service";
import { describeCron } from "@/server/modules/schedules/schedule.service";
import { TaskManager, type TaskRow } from "@/components/ai/task-manager";

export default async function AiTasksPage() {
  const ctx = await requirePermissionPage("ai:automate");

  const [tasks, devices] = await Promise.all([
    listTasks(ctx.team.id),
    prisma.device.findMany({
      where: { teamId: ctx.team.id },
      orderBy: { name: "asc" },
      select: { deviceId: true, name: true },
    }),
  ]);
  const byId = new Map(devices.map((d) => [d.deviceId, d.name]));

  const rows: TaskRow[] = tasks.map((t) => {
    const mine = t.userId === ctx.user.id;
    return {
      id: t.id,
      name: t.name,
      prompt: t.prompt,
      cron: t.cron,
      cronLabel: describeCron(t.cron),
      status: t.status,
      deviceIds: t.deviceIds,
      deviceNames: t.deviceIds.map((d) => byId.get(d) ?? d),
      notify: t.notify,
      webhookUrl: mine ? t.webhookUrl : t.webhookUrl ? "(set)" : null,
      nextRunAt: t.nextRunAt?.toISOString() ?? null,
      lastRunAt: t.lastRunAt?.toISOString() ?? null,
      lastStatus: t.lastStatus,
      pausedReason: t.pausedReason,
      runRequested: Boolean(t.manualRunRequestedAt),
      owner: t.user.name ?? t.user.email,
      mine,
      runs: t.runs.map((r) => ({
        id: r.id,
        trigger: r.trigger,
        status: r.status,
        reason: r.reason,
        output: r.output,
        proposals: r.proposals,
        tokens: r.promptTokens + r.completionTokens,
        delivered: r.delivered,
        startedAt: r.startedAt.toISOString(),
        // Sessions are private to the member the task runs as.
        sessionId: mine ? r.sessionId : null,
      })),
    };
  });

  return (
    <div className="flex flex-col gap-4 px-4 py-4 md:gap-6 md:py-6 lg:px-6">
      <p className="text-sm text-muted-foreground">
        Prompts the assistant runs on a schedule (UTC), with the permissions of the member who created them. It only
        reads and proposes: proposed commands are listed with each run and never run on their own. A missed window is not
        replayed, and a task pauses itself if its creator can no longer use the assistant.
      </p>
      <TaskManager
        tasks={rows}
        devices={devices}
        configured={isAiConfigured}
        canCreate={ctx.can("ai:use")}
      />
    </div>
  );
}
