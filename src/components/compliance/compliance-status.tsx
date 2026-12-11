import { Badge } from "@/components/ui/badge";
import {
  SEVERITY_LABELS,
  type ComplianceSeverityName,
  type ComplianceStatusName,
} from "@/lib/compliance";
import { CircleCheckIcon, CircleHelpIcon, CircleXIcon } from "lucide-react";

/** Timestamps render in UTC so server and browser agree on the text. */
export function formatUtc(iso: string): string {
  return `${iso.replace("T", " ").slice(0, 16)} UTC`;
}

export function SeverityBadge({ severity }: { severity: ComplianceSeverityName }) {
  if (severity === "CRITICAL") {
    return <Badge variant="destructive">{SEVERITY_LABELS.CRITICAL}</Badge>;
  }
  if (severity === "WARNING") {
    return (
      <Badge variant="outline" className="border-amber-500/50 text-amber-700 dark:text-amber-400">
        {SEVERITY_LABELS.WARNING}
      </Badge>
    );
  }
  return <Badge variant="secondary">{SEVERITY_LABELS.INFO}</Badge>;
}

const STATUS = {
  PASS: { label: "Pass", Icon: CircleCheckIcon, className: "text-emerald-600 dark:text-emerald-400" },
  FAIL: { label: "Fail", Icon: CircleXIcon, className: "text-destructive" },
  UNKNOWN: { label: "Unknown", Icon: CircleHelpIcon, className: "text-amber-700 dark:text-amber-400" },
} as const;

/** Icon plus word, so status never relies on colour alone. */
export function StatusMark({
  status,
  title,
}: {
  status: ComplianceStatusName;
  title?: string;
}) {
  const s = STATUS[status];
  return (
    <span className={`inline-flex items-center gap-1 text-xs font-medium ${s.className}`} title={title}>
      <s.Icon className="size-3.5 shrink-0" aria-hidden />
      {s.label}
    </span>
  );
}
