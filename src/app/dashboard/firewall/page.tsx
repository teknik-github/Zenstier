import Link from "next/link";
import { requirePermissionPage } from "@/server/modules/teams/context";
import { listFirewallOverview } from "@/server/modules/firewall/firewall.service";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

/** Fleet view of host firewalls and fail2ban. Changes are made per device. */
export default async function FirewallPage() {
  const ctx = await requirePermissionPage("device:read");
  const devices = await listFirewallOverview(ctx.team.id);

  const reporting = devices.filter((d) => d.firewall || d.fail2ban);
  const ufwOff = reporting.filter(
    (d) => d.firewall && d.firewall.status !== "active" && !d.firewall.other_firewall,
  );
  const f2bDown = reporting.filter((d) => d.fail2ban && !(d.fail2ban.installed && d.fail2ban.running));
  const pendingRollbacks = reporting.filter((d) => (d.firewall?.pending_rollbacks.length ?? 0) > 0);

  // The IPs banned on the most devices: a scan that hits several hosts.
  const banned = new Map<string, Set<string>>();
  for (const d of reporting) {
    for (const j of d.fail2ban?.jails ?? []) {
      for (const ip of j.banned) {
        const set = banned.get(ip) ?? new Set<string>();
        set.add(d.name);
        banned.set(ip, set);
      }
    }
  }
  const topBanned = [...banned.entries()]
    .map(([ip, hosts]) => ({ ip, hosts: [...hosts].sort() }))
    .sort((a, b) => b.hosts.length - a.hosts.length || a.ip.localeCompare(b.ip))
    .slice(0, 20);

  const stat = (label: string, value: number, bad: boolean) => (
    <div className="rounded-lg border p-3">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className={`text-2xl font-semibold tabular-nums ${bad && value > 0 ? "text-destructive" : ""}`}>{value}</p>
    </div>
  );

  return (
    <div className="flex flex-col gap-4 px-4 py-4 md:gap-6 md:py-6 lg:px-6">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {stat("Devices reporting", reporting.length, false)}
        {stat("Firewall not active", ufwOff.length, true)}
        {stat("fail2ban not running", f2bDown.length, true)}
        {stat("Changes awaiting keep", pendingRollbacks.length, true)}
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Devices</CardTitle>
        </CardHeader>
        <CardContent>
          {devices.length === 0 ? (
            <p className="text-sm text-muted-foreground">No devices yet.</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Device</TableHead>
                  <TableHead>Firewall</TableHead>
                  <TableHead>Incoming default</TableHead>
                  <TableHead>Rules</TableHead>
                  <TableHead>fail2ban</TableHead>
                  <TableHead>Banned now</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {devices.map((d) => {
                  const fw = d.firewall;
                  const f2b = d.fail2ban;
                  const fwLabel = !fw
                    ? "not reported"
                    : fw.status === "active"
                      ? "ufw active"
                      : fw.other_firewall
                        ? fw.other_firewall
                        : fw.ufw_installed
                          ? "ufw inactive"
                          : "none";
                  const fwOk = fw && (fw.status === "active" || fw.other_firewall);
                  const f2bLabel = !f2b ? "not reported" : !f2b.installed ? "not installed" : f2b.running ? `${f2b.jails.length} jail${f2b.jails.length === 1 ? "" : "s"}` : "stopped";
                  return (
                    <TableRow key={d.deviceId}>
                      <TableCell>
                        <Link href={`/dashboard/devices/${d.deviceId}?tab=firewall`} className="hover:underline">
                          {d.name}
                        </Link>
                        {!d.online && <span className="ml-2 text-xs text-muted-foreground">offline</span>}
                      </TableCell>
                      <TableCell>
                        <Badge variant={fw ? (fwOk ? "outline" : "destructive") : "ghost"}>{fwLabel}</Badge>
                        {(fw?.pending_rollbacks.length ?? 0) > 0 && (
                          <Badge variant="destructive" className="ml-1">rollback pending</Badge>
                        )}
                      </TableCell>
                      <TableCell className="font-mono text-xs">{fw?.status === "active" ? fw.default_incoming : "—"}</TableCell>
                      <TableCell className="text-xs tabular-nums">{fw?.ufw_installed ? fw.rules.length : "—"}</TableCell>
                      <TableCell>
                        <Badge variant={f2b ? (f2b.installed && f2b.running ? "outline" : "destructive") : "ghost"}>{f2bLabel}</Badge>
                      </TableCell>
                      <TableCell className="text-xs tabular-nums">{f2b?.running ? f2b.total_banned : "—"}</TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Most-banned IPs across the fleet</CardTitle>
        </CardHeader>
        <CardContent>
          {topBanned.length === 0 ? (
            <p className="text-sm text-muted-foreground">No device reports a banned IP.</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>IP</TableHead>
                  <TableHead>Banned on</TableHead>
                  <TableHead>Devices</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {topBanned.map((b) => (
                  <TableRow key={b.ip}>
                    <TableCell className="font-mono text-xs">{b.ip}</TableCell>
                    <TableCell className="text-xs tabular-nums">{b.hosts.length}</TableCell>
                    <TableCell className="max-w-96 truncate text-xs text-muted-foreground">{b.hosts.join(", ")}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
