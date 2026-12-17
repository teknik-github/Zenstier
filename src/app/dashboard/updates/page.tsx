import { requirePermissionPage } from "@/server/modules/teams/context";
import { listGroups } from "@/server/modules/devices/group.service";
import {
  getFleetVersions,
  listRollouts,
  readTargets,
} from "@/server/modules/rollouts/rollout.service";
import { getApprovalPolicy } from "@/server/modules/approvals/approval.service";
import { CANARY_WAVE, planNextStep, type RolloutDeviceState } from "@/lib/rollout-plan";
import { listTeamRollbacks } from "@/server/modules/devices/agent-rollback.service";
import { FleetVersions } from "@/components/updates/fleet-versions";
import { UpdateRollbacks } from "@/components/updates/update-rollbacks";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { RolloutForm } from "@/components/updates/rollout-form";
import {
  RolloutList,
  type RolloutDeviceView,
  type RolloutView,
} from "@/components/updates/rollout-list";

import { maintenanceByDevice } from "@/server/modules/maintenance/maintenance.service";

type Rollout = Awaited<ReturnType<typeof listRollouts>>[number];

function utc(ms: number) {
  return `${new Date(ms).toISOString().replace("T", " ").slice(0, 16)} UTC`;
}

/** What the driver will do next, in words, from the same planner it runs. */
function nextStep(r: Rollout, now: number, held: Set<string>): string | null {
  if (r.status === "PAUSED") return "Paused: nothing new is sent until it is resumed.";
  if (r.status !== "RUNNING") return null;
  const step = planNextStep(
    {
      canaryCount: r.canaryCount,
      waveSize: r.waveSize,
      waveIntervalMs: r.waveIntervalMinutes * 60_000,
      failureThresholdPercent: r.failureThresholdPercent,
    },
    r.devices.map((d) => ({
      id: d.id,
      state: d.state as RolloutDeviceState,
      wave: d.wave,
      position: d.position,
      online: d.device.status === "ONLINE",
      finishedAt: d.finishedAt?.getTime() ?? null,
      held: held.has(d.id),
    })),
    now,
  );
  switch (step.kind) {
    case "wait":
      if (step.held) return "Waiting for the remaining devices' maintenance windows to open.";
      return step.until
        ? `Next wave after ${utc(step.until)}.`
        : "Waiting for devices in the current wave to come back on the new version.";
    case "send":
      return step.wave === CANARY_WAVE
        ? `Sending the canary to ${step.deviceIds.length} device(s) shortly.`
        : `Sending wave ${step.wave} to ${step.deviceIds.length} device(s) shortly.`;
    case "halt":
      return `Halting: ${step.reason}.`;
    case "complete":
      return "Finishing.";
  }
}

function toView(r: Rollout, now: number, held: Set<string>): RolloutView {
  const devices: (RolloutDeviceView & { wave: number | null })[] = r.devices.map((d) => ({
    name: d.device.name,
    deviceId: d.device.deviceId,
    state: d.state,
    wave: d.wave,
    from: d.fromVersion,
    to: d.targetVersion,
    current: d.device.agentVersion,
    online: d.device.status === "ONLINE",
    error: d.error,
    sentAt: d.sentAt?.toISOString() ?? null,
    soakingSince: d.state === "SENT" ? (d.upgradedAt?.toISOString() ?? null) : null,
    finishedAt: d.finishedAt?.toISOString() ?? null,
  }));

  const waveNumbers = [...new Set(devices.flatMap((d) => (d.wave === null ? [] : [d.wave])))].sort(
    (a, b) => a - b,
  );
  const groups = waveNumbers.map((w) => ({
    label: w === CANARY_WAVE ? "Canary" : `Wave ${w}`,
    devices: devices.filter((d) => d.wave === w),
  }));
  const pending = devices.filter((d) => d.state === "PENDING");
  const skipped = devices.filter((d) => d.state === "SKIPPED" && d.wave === null);
  if (pending.length) groups.push({ label: "Not sent yet", devices: pending });
  if (skipped.length) groups.push({ label: "Skipped", devices: skipped });

  const count = (s: string) => devices.filter((d) => d.state === s).length;
  const targets = readTargets(r.targets);
  return {
    id: r.id,
    status: r.status,
    scope: r.scopeLabel,
    createdBy: r.createdBy.name ?? r.createdBy.email,
    createdAt: r.createdAt.toISOString(),
    finishedAt: r.finishedAt?.toISOString() ?? null,
    haltReason: r.haltReason,
    targets: Object.entries(targets)
      .map(([arch, t]) => ({ arch, version: t.version }))
      .sort((a, b) => a.arch.localeCompare(b.arch)),
    strategy: {
      canary:
        r.canaryPercent !== null
          ? `${r.canaryPercent}% (${r.canaryCount} device${r.canaryCount === 1 ? "" : "s"})`
          : `${r.canaryCount} device${r.canaryCount === 1 ? "" : "s"}`,
      waveSize: r.waveSize,
      waveIntervalMinutes: r.waveIntervalMinutes,
      failureThresholdPercent: r.failureThresholdPercent,
      updateTimeoutMinutes: r.updateTimeoutMinutes,
      soakMinutes: r.soakMinutes,
    },
    counts: {
      total: devices.length,
      pending: count("PENDING"),
      sent: count("SENT"),
      succeeded: count("SUCCEEDED"),
      failed: count("FAILED"),
      skipped: count("SKIPPED"),
    },
    next: nextStep(r, now, held),
    groups,
    maintenanceOnly: r.maintenanceOnly,
    heldOutsideWindow: r.maintenanceOnly ? held.size : 0,
  };
}

/**
 * Rendered per request; the planner needs a clock to say what comes next,
 * and, for maintenance-only rollouts, which pending devices are outside a
 * window (as the driver computes it).
 */
async function toViews(teamId: string, rollouts: Rollout[]): Promise<RolloutView[]> {
  const now = Date.now();
  const views: RolloutView[] = [];
  for (const r of rollouts) {
    const held = new Set<string>();
    if (r.maintenanceOnly && (r.status === "RUNNING" || r.status === "PAUSED")) {
      const pending = r.devices.filter((d) => d.state === "PENDING");
      const open = await maintenanceByDevice(
        teamId,
        pending.map((d) => ({ id: d.deviceId, groupId: d.device.groupId })),
        new Date(now),
      );
      for (const d of pending) if (!open.has(d.deviceId)) held.add(d.id);
    }
    views.push(toView(r, now, held));
  }
  return views;
}

export default async function AgentUpdatesPage() {
  const ctx = await requirePermissionPage("device:read");
  const canUpdate = ctx.can("device:update_agent");

  const [fleet, groups, rollouts, policy, rollbacks] = await Promise.all([
    getFleetVersions(ctx.team.id),
    canUpdate ? listGroups(ctx.team.id) : Promise.resolve([]),
    listRollouts(ctx.team.id),
    canUpdate && !ctx.can("command:approve")
      ? getApprovalPolicy(ctx.team.id)
      : Promise.resolve(null),
    listTeamRollbacks(ctx.team.id),
  ]);

  const views = await toViews(ctx.team.id, rollouts);
  const active = views.find((r) => r.status === "RUNNING" || r.status === "PAUSED") ?? null;

  return (
    <div className="flex flex-col gap-4 px-4 py-4 md:gap-6 md:py-6 lg:px-6">
      <p className="text-sm text-muted-foreground">
        Agent versions across the team, against the newest signed release for
        each architecture. A rollout installs that release in stages: a canary
        first, then waves, and stops when too many devices fail to come back
        on the new version.
      </p>
      <FleetVersions
        total={fleet.total}
        online={fleet.online}
        outdated={fleet.outdated}
        releases={fleet.releases.map((r) => ({ arch: r.arch, version: r.version }))}
        versions={fleet.versions}
      />
      {canUpdate && (
        <RolloutForm
          devices={fleet.scope}
          groups={groups.map((g) => ({ id: g.id, name: g.name }))}
          activeRollout={active !== null}
          approvalBlocked={policy !== null && policy.mode !== "OFF"}
        />
      )}
      <RolloutList rollouts={views} canManage={canUpdate} />
      {rollbacks.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Automatic rollbacks</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <p className="text-sm text-muted-foreground">
              Devices that put their previous agent back because a new release
              did not connect to the broker in time or kept crashing. A
              rollout that sent the release counts these devices as failed.
            </p>
            <UpdateRollbacks
              rollbacks={rollbacks.map((r) => ({
                id: r.id,
                device: r.device,
                failed: r.toVersion,
                restored: r.fromVersion,
                code: r.code,
                reason: r.reason,
                at: r.rolledBackAt.toISOString(),
              }))}
            />
          </CardContent>
        </Card>
      )}
    </div>
  );
}
