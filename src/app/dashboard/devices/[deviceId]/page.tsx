import Link from "next/link";
import { notFound } from "next/navigation";
import { requirePermissionPage } from "@/server/modules/teams/context";
import { prisma } from "@/server/infrastructure/db/prisma";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  DeviceInventory,
  type InventoryData,
} from "@/components/devices/device-inventory";
import { DeviceFiles } from "@/components/devices/device-files";
import { AgentUpdateButton } from "@/components/devices/agent-update-button";
import { CredentialRotationPanel } from "@/components/devices/credential-rotation-panel";
import { isRotationInFlight } from "@/server/modules/devices/credential-rotation";
import { DeviceTerminal } from "@/components/devices/device-terminal";
import { DeviceLogs } from "@/components/devices/device-logs";
import { env } from "@/server/config/env";
import {
  DeviceCompliance,
  type DeviceComplianceData,
} from "@/components/compliance/device-compliance";
import { getDeviceCompliance } from "@/server/modules/compliance/compliance.service";
import { describeRule, parseRuleConfig } from "@/lib/compliance";
import { DeviceFirewall } from "@/components/firewall/device-firewall";
import { fail2banFrom, firewallFrom } from "@/server/modules/firewall/firewall-facts";
import { listDeviceRollbacks } from "@/server/modules/devices/agent-rollback.service";
import { UpdateRollbacks } from "@/components/updates/update-rollbacks";
import { IntegrityPanel } from "@/components/devices/integrity-panel";
import { getIntegrityView } from "@/server/modules/devices/integrity.service";
import { DeviceNetworkAccess } from "@/components/devices/device-network-access";
import { listDeviceIpHistory } from "@/server/modules/devices/ip-observations";
import { brokerPolicyStatus, effectiveCidrs } from "@/server/modules/devices/ip-policy";
import { canVerifyClientAddress } from "@/server/infrastructure/net/client-ip";
import { ipMatchesAny } from "@/lib/ip";
import { maintenanceByDevice, summarise } from "@/server/modules/maintenance/maintenance.service";
import { MaintenanceBanner } from "@/components/maintenance/maintenance-badge";
import { StartMaintenanceButton } from "@/components/maintenance/start-maintenance-button";
import { loadTeamFindings } from "@/server/modules/vulnerabilities/vuln.service";
import { DeviceVulnerabilities } from "@/components/vulnerabilities/device-vulnerabilities";
import { DeviceAccess } from "@/components/host-access/device-access";
import { hostAccessFrom } from "@/server/modules/host-access/host-access-facts";

export default async function DeviceDetailPage({
  params,
  searchParams,
}: {
  params: Promise<{ deviceId: string }>;
  searchParams: Promise<{ [key: string]: string | string[] | undefined }>;
}) {
  const ctx = await requirePermissionPage("device:read");
  const { deviceId } = await params;
  // ?tab= lets links (e.g. an approved terminal request) land on a tab.
  const { tab: tabParam } = await searchParams;

  // Scoped to the team: another team's device id is a 404, not a 403, so the
  // page does not confirm that it exists.
  const device = await prisma.device.findFirst({
    where: { teamId: ctx.team.id, deviceId },
    include: {
      facts: true,
      tokens: { select: { status: true } },
      team: { select: { deviceAllowedCidrs: true } },
    },
  });
  if (!device) notFound();

  const f = device.facts;
  const inventory: InventoryData | null = f
    ? {
        packageManager: f.packageManager,
        packagesTotal: f.packagesTotal,
        pendingUpdates: f.pendingUpdates,
        securityUpdates: f.securityUpdates,
        rebootRequired: f.rebootRequired,
        packages: f.packages as InventoryData["packages"],
        updates: f.updates as InventoryData["updates"],
        services: f.services as InventoryData["services"],
        listeners: f.listeners as InventoryData["listeners"],
        errors: (f.errors as InventoryData["errors"]) ?? null,
        truncated: f.truncated,
        collectedAt: f.collectedAt?.toISOString() ?? null,
        requestedAt: f.requestedAt?.toISOString() ?? null,
      }
    : null;

  const online = device.status === "ONLINE";
  const rollbacks = await listDeviceRollbacks(ctx.team.id, device.id);
  const maintenance = summarise((await maintenanceByDevice(ctx.team.id, [device])).get(device.id));

  const integrityView = await getIntegrityView(device.id);
  const integrity = integrityView
    ? {
        ...integrityView,
        reportedAt: integrityView.reportedAt.toLocaleString(),
        baselineAt: integrityView.baselineAt.toLocaleString(),
        suspectedAt: integrityView.suspectedAt?.toLocaleString() ?? null,
        acknowledgedAt: integrityView.acknowledgedAt?.toLocaleString() ?? null,
      }
    : null;
  const effectiveAllowlist = effectiveCidrs(device, device.team);
  const [ipHistory, ipBroker] = await Promise.all([
    listDeviceIpHistory(device.id),
    brokerPolicyStatus(),
  ]);

  const rotation = device.credentialRotationState;
  const rotationInFlight = isRotationInFlight(rotation, device.credentialRotationUpdatedAt);

  const update = ctx.can("device:update_agent")
    ? await (async () => {
        const { availableUpdate } = await import(
          "@/server/modules/devices/agent-update.service"
        );
        return availableUpdate(device);
      })()
    : null;

  // The host's own allow list (agent config) can switch these off; the agent
  // would refuse them anyway, so the tabs are not offered.
  const hostAllow = integrityView?.allow ?? null;
  const canTerminal = ctx.can("terminal:open") && hostAllow?.pty !== false;
  const terminals = canTerminal
    ? await (async () => {
        const { listTerminals } = await import(
          "@/server/modules/terminal/terminal.service"
        );
        const rows = await listTerminals(ctx.team.id, device.id);
        return rows.map(({ userId, ...r }) => ({
          ...r,
          mine: userId === ctx.user.id,
          openedAt: r.openedAt.toISOString(),
          closedAt: r.closedAt?.toISOString() ?? null,
        }));
      })()
    : [];

  // The caller's own terminal request on this device, if the approval
  // policy held one: waiting, or approved with the grant not yet spent.
  const terminalApproval = canTerminal
    ? await (async () => {
        const now = new Date();
        const rows = await prisma.commandApprovalRequest.findMany({
          where: {
            teamId: ctx.team.id,
            requesterId: ctx.user.id,
            kind: "TERMINAL",
            targetDeviceIds: { has: device.deviceId },
            OR: [
              { status: "PENDING", expiresAt: { gt: now } },
              { status: "APPROVED", grantUsedAt: null, grantExpiresAt: { gt: now } },
            ],
          },
          orderBy: { createdAt: "desc" },
          select: { id: true, status: true, expiresAt: true, reasons: true, grantExpiresAt: true },
        });
        const pending = rows.find((r) => r.status === "PENDING");
        const grant = rows.find((r) => r.status === "APPROVED");
        return {
          pending: pending
            ? {
                requestId: pending.id,
                expiresAt: pending.expiresAt.toISOString(),
                reasons: pending.reasons,
              }
            : null,
          grantUntil: grant?.grantExpiresAt?.toISOString() ?? null,
        };
      })()
    : undefined;

  const canReadLogs = ctx.can("device:read_logs") && hostAllow?.logs !== false;
  const logUnits = (inventory?.services ?? [])
    .map((s) => s.name)
    .filter((n): n is string => typeof n === "string")
    .slice(0, 2000);

  const canTransfer = ctx.can("file:transfer") && hostAllow?.file_transfer !== false;
  const transfers = canTransfer
    ? await (async () => {
        const { listTransfers } = await import(
          "@/server/modules/transfers/transfer.service"
        );
        const rows = await listTransfers(ctx.team.id, device.id);
        return rows.map((r) => ({
          ...r,
          createdAt: r.createdAt.toISOString(),
        }));
      })()
    : [];

  // Viewing compliance results follows device:read, like the page itself.
  const complianceRows = await getDeviceCompliance(ctx.team.id, device.id);
  const compliance: DeviceComplianceData = {
    results: complianceRows.results.map((r) => {
      const config = parseRuleConfig(r.rule.type, r.rule.config);
      return {
        ruleName: r.rule.name,
        severity: r.rule.severity,
        description: config ? describeRule(config) : "",
        status: r.status,
        detail: r.detail,
        since: r.since.toISOString(),
        evaluatedAt: r.evaluatedAt.toISOString(),
      };
    }),
    transitions: complianceRows.transitions.map((t) => ({
      ruleName: t.rule.name,
      from: t.fromStatus,
      to: t.toStatus,
      detail: t.detail,
      at: t.at.toISOString(),
    })),
  };
  const failingChecks = compliance.results.filter((r) => r.status === "FAIL").length;

  // Vulnerability findings follow device:read like the rest of the page.
  const [{ rows: vulnRows }, vulnScan] = await Promise.all([
    loadTeamFindings(ctx.team.id, { deviceRowId: device.id }),
    prisma.deviceVulnScan.findUnique({ where: { deviceId: device.id } }),
  ]);
  const openVulns = vulnRows.filter((r) => !r.ignored).length;

  // Firewall state is part of the inventory, so viewing it needs only
  // device:read; changing it needs firewall:manage.
  const sshListener = inventory?.listeners.find(
    (l) => l.proto.startsWith("tcp") && l.process === "sshd",
  );

  return (
    <div className="flex flex-col gap-4 px-4 py-4 md:gap-6 md:py-6 lg:px-6">
      <Link
        href="/dashboard/devices"
        className="text-sm text-muted-foreground hover:text-foreground"
      >
        ← All devices
      </Link>

      {maintenance && <MaintenanceBanner windows={maintenance.windows} />}

      <Card>
        <CardHeader>
          <CardTitle className="flex flex-wrap items-center gap-2 text-base">
            <span
              className={`size-2.5 rounded-full ${online ? "bg-emerald-500" : "bg-muted-foreground/40"}`}
              aria-hidden
            />
            {device.name}
            <Badge variant="outline">{online ? "online" : "offline"}</Badge>
            {integrity?.state === "SUSPECTED" && (
              <Badge variant="destructive">tamper suspected</Badge>
            )}
            {failingChecks > 0 && (
              <Badge variant="destructive">
                {failingChecks} failing compliance check{failingChecks === 1 ? "" : "s"}
              </Badge>
            )}
            {maintenance && <Badge variant="outline">in maintenance</Badge>}
          </CardTitle>
        </CardHeader>
        <CardContent>
          <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-sm sm:grid-cols-3 lg:grid-cols-4">
            {[
              ["Device ID", device.deviceId],
              ["Hostname", device.hostname],
              ["OS", [device.osName, device.osVersion].filter(Boolean).join(" ")],
              ["Kernel", device.kernel],
              ["Architecture", device.arch],
              ["Agent", device.agentVersion],
              ["Last seen", device.lastSeenAt?.toLocaleString()],
            ].map(([label, value]) => (
              <div key={label}>
                <dt className="text-xs text-muted-foreground">{label}</dt>
                <dd className="truncate font-mono text-xs">{value || "—"}</dd>
              </div>
            ))}
          </dl>
          {rollbacks.length > 0 && (
            <div className="mt-4 space-y-2">
              <p className="text-xs text-muted-foreground">
                Automatic update rollbacks: the agent put its previous binary
                back because the new release did not confirm itself.
              </p>
              <UpdateRollbacks
                rollbacks={rollbacks.map((r) => ({
                  id: r.id,
                  failed: r.toVersion,
                  restored: r.fromVersion,
                  code: r.code,
                  reason: r.reason,
                  at: r.rolledBackAt.toISOString(),
                }))}
              />
            </div>
          )}
          <div className="mt-4">
            <CredentialRotationPanel
              deviceId={device.deviceId}
              online={online}
              enrolled={device.tokens.some((t) => t.status === "CONSUMED")}
              canRotate={ctx.can("device:rotate_credential")}
              state={rotation}
              inFlight={rotationInFlight}
              rotatedAt={device.credentialRotatedAt?.toLocaleString() ?? null}
              updatedAt={device.credentialRotationUpdatedAt?.toLocaleString() ?? null}
              error={device.credentialRotationError}
            />
          </div>
          <div className="mt-4">
            <IntegrityPanel
              deviceId={device.deviceId}
              data={integrity}
              canManage={ctx.can("device:manage_integrity")}
            />
          </div>
          {ctx.can("maintenance:manage") && (
            <div className="mt-4">
              <StartMaintenanceButton
                target={{ kind: "device", deviceId: device.deviceId }}
                label={device.name}
              />
            </div>
          )}
          {update && (
            <div className="mt-4">
              <AgentUpdateButton
                deviceId={device.deviceId}
                version={update.version}
                online={online}
              />
            </div>
          )}
        </CardContent>
      </Card>

      <Tabs
        defaultValue={
          (tabParam === "terminal" && canTerminal) ||
          (tabParam === "files" && canTransfer) ||
          (tabParam === "logs" && canReadLogs) ||
          tabParam === "compliance" ||
          tabParam === "firewall" ||
          tabParam === "network" ||
          tabParam === "vulnerabilities" ||
          tabParam === "access"
            ? tabParam
            : "inventory"
        }
      >
        <TabsList>
          <TabsTrigger value="inventory">Inventory</TabsTrigger>
          <TabsTrigger value="compliance">
            Compliance{failingChecks > 0 ? ` (${failingChecks} failing)` : ""}
          </TabsTrigger>
          <TabsTrigger value="firewall">Firewall</TabsTrigger>
          <TabsTrigger value="network">Network access</TabsTrigger>
          <TabsTrigger value="vulnerabilities">
            Vulnerabilities{openVulns > 0 ? ` (${openVulns})` : ""}
          </TabsTrigger>
          <TabsTrigger value="access">Access</TabsTrigger>
          {canTerminal && <TabsTrigger value="terminal">Terminal</TabsTrigger>}
          {canTransfer && <TabsTrigger value="files">Files</TabsTrigger>}
          {canReadLogs && <TabsTrigger value="logs">Logs</TabsTrigger>}
        </TabsList>
        <TabsContent value="inventory">
          <Card>
            <CardContent className="pt-6">
              <DeviceInventory
                deviceId={device.deviceId}
                online={online}
                inventory={inventory}
                canRefresh={ctx.can("device:update")}
                canPatch={ctx.can("device:patch")}
                deviceName={device.name}
              />
            </CardContent>
          </Card>
        </TabsContent>
        <TabsContent value="compliance">
          <Card>
            <CardContent className="pt-6">
              <DeviceCompliance data={compliance} />
            </CardContent>
          </Card>
        </TabsContent>
        <TabsContent value="firewall">
          <Card>
            <CardContent className="pt-6">
              <DeviceFirewall
                deviceId={device.deviceId}
                deviceName={device.name}
                online={online}
                canManage={ctx.can("firewall:manage")}
                firewall={firewallFrom(f?.firewall)}
                fail2ban={fail2banFrom(f?.fail2ban)}
                sshPort={sshListener?.port ?? 22}
                collectedAt={f?.collectedAt?.toISOString() ?? null}
              />
            </CardContent>
          </Card>
        </TabsContent>
        <TabsContent value="access">
          <Card>
            <CardContent className="pt-6">
              <DeviceAccess
                deviceId={device.deviceId}
                deviceName={device.name}
                online={online}
                canManage={ctx.can("host_access:manage")}
                hostAccess={hostAccessFrom(f?.hostAccess)}
                collectedAt={f?.collectedAt?.toISOString() ?? null}
              />
            </CardContent>
          </Card>
        </TabsContent>
        <TabsContent value="network">
          <Card>
            <CardContent className="pt-6">
              <DeviceNetworkAccess
                deviceId={device.deviceId}
                deviceName={device.name}
                observedIp={device.lastBrokerIp}
                observedAt={device.lastBrokerIpAt?.toLocaleString() ?? null}
                history={ipHistory.map((h) => ({
                  ip: h.ip,
                  firstSeenAt: h.firstSeenAt.toLocaleString(),
                  lastConnectedAt: h.lastConnectedAt?.toLocaleString() ?? null,
                  connectCount: h.connectCount,
                  lastBlockedAt: h.lastBlockedAt?.toLocaleString() ?? null,
                  blockedCount: h.blockedCount,
                  allowed: effectiveAllowlist.length === 0 || ipMatchesAny(h.ip, effectiveAllowlist),
                }))}
                inherit={device.ipPolicyInherit}
                allowlist={device.allowedCidrs}
                teamDefault={device.team.deviceAllowedCidrs}
                canManage={ctx.can("device:manage_network")}
                canVerifyHttp={canVerifyClientAddress()}
                // Only where it matters: an unrestricted device loses nothing.
                brokerProblem={
                  effectiveAllowlist.length === 0
                    ? null
                    : ipBroker && !ipBroker.ok
                      ? (ipBroker.error ?? "unknown error")
                      : (ipBroker?.loadError ?? null)
                }
              />
            </CardContent>
          </Card>
        </TabsContent>
        <TabsContent value="vulnerabilities">
          <Card>
            <CardContent className="pt-6">
              <DeviceVulnerabilities
                deviceId={device.deviceId}
                deviceName={device.name}
                rows={vulnRows.map((r) => ({
                  id: r.id,
                  deviceId: r.deviceId,
                  deviceName: r.deviceName,
                  advisoryId: r.advisoryId,
                  severity: r.severity,
                  score: r.score,
                  summary: r.summary,
                  cves: r.cves,
                  packageName: r.packageName,
                  installedVersion: r.installedVersion,
                  fixedVersion: r.fixedVersion,
                  firstSeenAt: r.firstSeenAt.toISOString(),
                  ignored: r.ignored
                    ? { ...r.ignored, expiresAt: r.ignored.expiresAt?.toISOString() ?? null }
                    : null,
                }))}
                scan={
                  vulnScan
                    ? {
                        status: vulnScan.status,
                        ecosystem: vulnScan.ecosystem,
                        error: vulnScan.error,
                        scannedAt: vulnScan.scannedAt.toISOString(),
                        packagesScanned: vulnScan.packagesScanned,
                        packagesTotal: vulnScan.packagesTotal,
                        requested: vulnScan.requestedAt !== null,
                      }
                    : null
                }
                canManage={ctx.can("vuln:manage")}
                canPatch={ctx.can("device:patch")}
              />
            </CardContent>
          </Card>
        </TabsContent>
        {canTerminal && (
          // Kept mounted: switching tabs must not drop a live shell.
          <TabsContent value="terminal" keepMounted>
            <Card>
              <CardContent className="pt-6">
                <DeviceTerminal
                  deviceId={device.deviceId}
                  online={online}
                  idleMinutes={env.TERMINAL_IDLE_MINUTES}
                  sessions={terminals}
                  canAudit={ctx.can("terminal:read_transcripts")}
                  approval={terminalApproval}
                />
              </CardContent>
            </Card>
          </TabsContent>
        )}
        {canReadLogs && (
          // Kept mounted: switching tabs must not end a live view.
          <TabsContent value="logs" keepMounted>
            <Card>
              <CardContent className="pt-6">
                <DeviceLogs deviceId={device.deviceId} online={online} units={logUnits} />
              </CardContent>
            </Card>
          </TabsContent>
        )}
        {canTransfer && (
          <TabsContent value="files">
            <Card>
              <CardContent className="pt-6">
                <DeviceFiles
                  deviceId={device.deviceId}
                  online={online}
                  maxMb={env.FILE_TRANSFER_MAX_MB}
                  transfers={transfers}
                />
              </CardContent>
            </Card>
          </TabsContent>
        )}
      </Tabs>
    </div>
  );
}
