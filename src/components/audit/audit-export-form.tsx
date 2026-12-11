"use client";

import { useState } from "react";
import { DownloadIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

const FORMATS = { csv: "CSV", jsonl: "JSON Lines" };

/**
 * A plain GET form: the browser downloads the streamed response itself, so a
 * large export never passes through client-side JavaScript.
 */
export function AuditExportForm({
  actions,
  actors,
}: {
  actions: { value: string; label: string }[];
  actors: string[];
}) {
  const [format, setFormat] = useState<keyof typeof FORMATS>("csv");
  const [action, setAction] = useState("all");
  const actionItems = {
    all: "Any action",
    ...Object.fromEntries(actions.map((a) => [a.value, a.label])),
  };

  return (
    <form method="get" action="/api/audit/export" className="space-y-3">
      <div className="flex flex-wrap items-end gap-3">
        <div className="space-y-1">
          <Label htmlFor="audit-from" className="text-xs text-muted-foreground">
            From (UTC)
          </Label>
          <Input id="audit-from" name="from" type="date" className="w-40" />
        </div>
        <div className="space-y-1">
          <Label htmlFor="audit-to" className="text-xs text-muted-foreground">
            To (UTC, inclusive)
          </Label>
          <Input id="audit-to" name="to" type="date" className="w-40" />
        </div>
        <div className="space-y-1">
          <span className="block text-xs text-muted-foreground">Action</span>
          <Select
            name="action"
            value={action}
            items={actionItems}
            onValueChange={(v) => v && setAction(v)}
          >
            <SelectTrigger className="w-52" size="sm" aria-label="Action">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {Object.entries(actionItems).map(([value, label]) => (
                <SelectItem key={value} value={value}>
                  {label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="space-y-1">
          <Label htmlFor="audit-actor" className="text-xs text-muted-foreground">
            Actor
          </Label>
          <Input
            id="audit-actor"
            name="actor"
            type="email"
            list="audit-actors"
            placeholder="Anyone"
            className="w-56"
          />
          <datalist id="audit-actors">
            {actors.map((email) => (
              <option key={email} value={email} />
            ))}
          </datalist>
        </div>
        <div className="space-y-1">
          <span className="block text-xs text-muted-foreground">Format</span>
          <Select
            name="format"
            value={format}
            items={FORMATS}
            onValueChange={(v) => v && setFormat(v as keyof typeof FORMATS)}
          >
            <SelectTrigger className="w-36" size="sm" aria-label="Format">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {Object.entries(FORMATS).map(([value, label]) => (
                <SelectItem key={value} value={value}>
                  {label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <Button type="submit" size="sm">
          <DownloadIcon />
          Download
        </Button>
      </div>
      <p className="text-xs text-muted-foreground">
        Leave a field blank to include everything. Exports are recorded in the
        audit log.
      </p>
    </form>
  );
}
