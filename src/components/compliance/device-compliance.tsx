import Link from "next/link";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import type {
  ComplianceSeverityName,
  ComplianceStatusName,
} from "@/lib/compliance";
import { SeverityBadge, StatusMark, formatUtc } from "./compliance-status";

export interface DeviceComplianceData {
  results: {
    ruleName: string;
    severity: ComplianceSeverityName;
    description: string;
    status: ComplianceStatusName;
    detail: string;
    since: string;
    evaluatedAt: string;
  }[];
  transitions: {
    ruleName: string;
    from: ComplianceStatusName | null;
    to: ComplianceStatusName;
    detail: string;
    at: string;
  }[];
}

const ORDER: Record<ComplianceStatusName, number> = { FAIL: 0, UNKNOWN: 1, PASS: 2 };

/** Compliance tab on the device page. Rendered on the server; no state. */
export function DeviceCompliance({ data }: { data: DeviceComplianceData }) {
  if (data.results.length === 0) {
    return (
      <p className="text-sm text-muted-foreground">
        No compliance rules apply to this device.{" "}
        <Link href="/dashboard/compliance" className="underline">
          Manage rules
        </Link>
      </p>
    );
  }

  const results = [...data.results].sort(
    (a, b) => ORDER[a.status] - ORDER[b.status] || a.ruleName.localeCompare(b.ruleName),
  );

  return (
    <div className="space-y-6">
      <div className="overflow-x-auto">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Status</TableHead>
              <TableHead>Rule</TableHead>
              <TableHead>Severity</TableHead>
              <TableHead>Detail</TableHead>
              <TableHead>Since</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {results.map((r) => (
              <TableRow key={r.ruleName}>
                <TableCell>
                  <StatusMark status={r.status} />
                </TableCell>
                <TableCell>
                  <div className="font-medium">{r.ruleName}</div>
                  <div className="text-xs text-muted-foreground">{r.description}</div>
                </TableCell>
                <TableCell>
                  <SeverityBadge severity={r.severity} />
                </TableCell>
                <TableCell className="max-w-md whitespace-normal text-xs text-muted-foreground">
                  {r.detail}
                </TableCell>
                <TableCell
                  className="text-xs whitespace-nowrap text-muted-foreground"
                  title={`Last checked ${formatUtc(r.evaluatedAt)}`}
                >
                  {formatUtc(r.since)}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>

      {data.transitions.length > 0 && (
        <div className="space-y-2">
          <h3 className="text-sm font-medium">Recent changes</h3>
          <ul className="space-y-1.5 text-xs">
            {data.transitions.map((t, i) => (
              <li key={i} className="flex flex-wrap items-center gap-2">
                <span className="whitespace-nowrap text-muted-foreground">{formatUtc(t.at)}</span>
                <span className="font-medium">{t.ruleName}</span>
                {t.from ? <StatusMark status={t.from} /> : <span className="text-muted-foreground">first check</span>}
                <span aria-hidden>→</span>
                <span className="sr-only">to</span>
                <StatusMark status={t.to} />
                <span className="text-muted-foreground">{t.detail}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
