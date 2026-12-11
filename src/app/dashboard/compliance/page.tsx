import { requirePermissionPage } from "@/server/modules/teams/context";
import { getOverview } from "@/server/modules/compliance/compliance.service";
import { describeRule, parseRuleConfig } from "@/lib/compliance";
import {
  ComplianceManager,
  type ComplianceDevice,
  type ComplianceResultRow,
  type ComplianceRuleRow,
} from "@/components/compliance/compliance-manager";

export default async function CompliancePage() {
  // Results describe the fleet, so viewing follows device visibility.
  const ctx = await requirePermissionPage("device:read");
  const { rules, devices, results, groups } = await getOverview(ctx.team.id);

  const publicId = new Map(devices.map((d) => [d.id, d.deviceId]));
  const counts = new Map<string, { PASS: number; FAIL: number; UNKNOWN: number }>();
  for (const r of results) {
    const c = counts.get(r.ruleId) ?? { PASS: 0, FAIL: 0, UNKNOWN: 0 };
    c[r.status] += 1;
    counts.set(r.ruleId, c);
  }

  const ruleRows: ComplianceRuleRow[] = rules.map((r) => {
    const config = parseRuleConfig(r.type, r.config);
    return {
      id: r.id,
      name: r.name,
      config,
      description: config ? describeRule(config) : "Invalid configuration",
      severity: r.severity,
      enabled: r.enabled,
      scope: r.scope,
      groupId: r.groupId,
      groupName: r.group?.name ?? null,
      counts: counts.get(r.id) ?? { PASS: 0, FAIL: 0, UNKNOWN: 0 },
    };
  });

  const deviceRows: ComplianceDevice[] = devices.map((d) => ({
    deviceId: d.deviceId,
    name: d.name,
    online: d.status === "ONLINE",
  }));

  const resultRows: ComplianceResultRow[] = results.flatMap((r) => {
    const deviceId = publicId.get(r.deviceId);
    if (!deviceId) return [];
    return [
      {
        ruleId: r.ruleId,
        deviceId,
        status: r.status,
        detail: r.detail,
        since: r.since.toISOString(),
        evaluatedAt: r.evaluatedAt.toISOString(),
      },
    ];
  });

  return (
    <div className="flex flex-col gap-4 px-4 py-4 md:gap-6 md:py-6 lg:px-6">
      <p className="text-sm text-muted-foreground">
        Declare how hosts should look. Checks run on the server against the
        inventory agents already report, whenever a new collection arrives and
        whenever a rule changes. Nothing is executed on the devices. To be
        notified, add a <span className="font-medium">Compliance violation</span>{" "}
        rule on the Alerts page.
      </p>
      <ComplianceManager
        rules={ruleRows}
        devices={deviceRows}
        results={resultRows}
        groups={groups}
        canManage={ctx.can("compliance:manage")}
      />
    </div>
  );
}
