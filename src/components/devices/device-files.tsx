"use client";

import { useEffect, useRef, useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { pullFileAction } from "@/app/_actions/devices";
import { useEventStream } from "@/components/realtime/event-stream";
import {
  ApprovalHeldNotice,
  type HeldRequest,
} from "@/components/approvals/approval-held-notice";

export interface TransferRow {
  id: string;
  direction: "PUSH" | "PULL";
  remotePath: string;
  size: number | null;
  sha256: string | null;
  status: string;
  error: string | null;
  createdAt: string;
  by: string;
  downloadable: boolean;
}

function formatBytes(n: number | null) {
  if (n === null) return "—";
  if (n < 1024) return `${n} B`;
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(1)} MB`;
  return `${(n / 1024 ** 3).toFixed(2)} GB`;
}

const STATUS_VARIANT: Record<string, "default" | "secondary" | "destructive" | "outline"> = {
  COMPLETED: "default",
  FAILED: "destructive",
  EXPIRED: "outline",
  PENDING: "secondary",
  IN_PROGRESS: "secondary",
};

export function DeviceFiles({
  deviceId,
  online,
  maxMb,
  transfers,
}: {
  deviceId: string;
  online: boolean;
  maxMb: number;
  transfers: TransferRow[];
}) {
  const router = useRouter();
  const { transfers: live } = useEventStream();
  const fileRef = useRef<HTMLInputElement>(null);
  const [pushPath, setPushPath] = useState("/tmp/");
  const [mode, setMode] = useState("644");
  const [pullPath, setPullPath] = useState("");
  const [uploading, setUploading] = useState(false);
  const [pulling, startPull] = useTransition();
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  // Set when the approval policy held the last push or pull.
  const [held, setHeld] = useState<{ request: HeldRequest; what: string } | null>(null);

  // Re-read the list whenever a transfer the page shows changes state live.
  const liveKey = transfers
    .map((t) => `${t.id}:${live[t.id] ?? t.status}`)
    .join(",");
  const newLive = Object.keys(live).some((id) => !transfers.some((t) => t.id === id));
  useEffect(() => {
    const changed = transfers.some((t) => live[t.id] && live[t.id] !== t.status);
    if (changed || newLive) router.refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [liveKey, newLive]);

  async function push(e: React.FormEvent) {
    e.preventDefault();
    const file = fileRef.current?.files?.[0];
    if (!file) return setMessage({ ok: false, text: "Choose a file first." });
    if (file.size > maxMb * 1024 * 1024) {
      return setMessage({ ok: false, text: `File is larger than the ${maxMb} MB limit.` });
    }
    setUploading(true);
    setMessage(null);
    setHeld(null);
    try {
      const q = new URLSearchParams({ device: deviceId, path: pushPath, name: file.name, mode });
      const res = await fetch(`/api/v1/transfers?${q}`, {
        method: "POST",
        body: file,
        headers: { "Content-Type": "application/octet-stream" },
      });
      const body = (await res.json().catch(() => ({}))) as {
        error?: string;
        approval?: HeldRequest;
      };
      if (!res.ok) throw new Error(body.error ?? `Upload failed (${res.status})`);
      if (body.approval) {
        setHeld({ request: body.approval, what: `Sending ${file.name} to the device` });
      } else {
        setMessage({ ok: true, text: "Uploaded. The device is fetching it now." });
      }
      if (fileRef.current) fileRef.current.value = "";
      router.refresh();
    } catch (err) {
      setMessage({ ok: false, text: err instanceof Error ? err.message : "Upload failed" });
    } finally {
      setUploading(false);
    }
  }

  function pull(e: React.FormEvent) {
    e.preventDefault();
    setMessage(null);
    setHeld(null);
    startPull(async () => {
      const res = await pullFileAction(deviceId, pullPath);
      if (res.ok && res.approval) {
        setHeld({ request: res.approval, what: `Fetching ${pullPath}` });
        return;
      }
      setMessage(
        res.ok
          ? { ok: true, text: "Requested. The file appears below when the device has sent it." }
          : { ok: false, text: res.error ?? "Could not start the transfer" },
      );
      if (res.ok) router.refresh();
    });
  }

  return (
    <div className="flex flex-col gap-6">
      <p className="text-sm text-muted-foreground">
        Files are written and read as the agent&apos;s user (usually root). Up to {maxMb} MB per
        file. The device verifies every file against its SHA-256 before it is accepted.
      </p>

      <div className="grid gap-6 lg:grid-cols-2">
        <form onSubmit={push} className="flex flex-col gap-3 rounded-lg border p-4">
          <h3 className="text-sm font-medium">Send a file to the device</h3>
          <div className="grid gap-1.5">
            <Label htmlFor="push-file">File</Label>
            <Input id="push-file" ref={fileRef} type="file" required />
          </div>
          <div className="grid grid-cols-[1fr_5rem] gap-3">
            <div className="grid gap-1.5">
              <Label htmlFor="push-path">Destination</Label>
              <Input
                id="push-path"
                value={pushPath}
                onChange={(e) => setPushPath(e.target.value)}
                className="font-mono"
                placeholder="/tmp/ or /etc/app/config.yml"
                required
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="push-mode">Mode</Label>
              <Input
                id="push-mode"
                value={mode}
                onChange={(e) => setMode(e.target.value)}
                className="font-mono"
                pattern="[0-7]{3,4}"
                required
              />
            </div>
          </div>
          <p className="text-xs text-muted-foreground">
            A path ending in / keeps the file&apos;s name. An existing file is replaced.
          </p>
          <Button type="submit" disabled={!online || uploading} className="self-start">
            {uploading ? "Uploading…" : "Send file"}
          </Button>
        </form>

        <form onSubmit={pull} className="flex flex-col gap-3 rounded-lg border p-4">
          <h3 className="text-sm font-medium">Fetch a file from the device</h3>
          <div className="grid gap-1.5">
            <Label htmlFor="pull-path">Path on the device</Label>
            <Input
              id="pull-path"
              value={pullPath}
              onChange={(e) => setPullPath(e.target.value)}
              className="font-mono"
              placeholder="/var/log/syslog"
              required
            />
          </div>
          <p className="text-xs text-muted-foreground">
            Regular files only. Fetched files can be downloaded for a limited time.
          </p>
          <Button
            type="submit"
            variant="outline"
            disabled={!online || pulling}
            className="self-start"
          >
            {pulling ? "Requesting…" : "Fetch file"}
          </Button>
        </form>
      </div>

      {!online && (
        <p className="text-sm text-muted-foreground">The device is offline.</p>
      )}
      {message && (
        <p
          role={message.ok ? "status" : "alert"}
          className={`text-sm ${message.ok ? "text-muted-foreground" : "text-destructive"}`}
        >
          {message.text}
        </p>
      )}
      {held && <ApprovalHeldNotice held={held.request} what={held.what} />}

      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Direction</TableHead>
            <TableHead>Path</TableHead>
            <TableHead>Size</TableHead>
            <TableHead>Status</TableHead>
            <TableHead>By</TableHead>
            <TableHead>When</TableHead>
            <TableHead />
          </TableRow>
        </TableHeader>
        <TableBody>
          {transfers.length === 0 && (
            <TableRow>
              <TableCell colSpan={7} className="text-center text-sm text-muted-foreground">
                No transfers yet.
              </TableCell>
            </TableRow>
          )}
          {transfers.map((t) => {
            const status = live[t.id] ?? t.status;
            return (
              <TableRow key={t.id}>
                <TableCell className="text-xs">{t.direction === "PUSH" ? "→ device" : "← device"}</TableCell>
                <TableCell className="max-w-80 truncate font-mono text-xs" title={t.remotePath}>
                  {t.remotePath}
                </TableCell>
                <TableCell className="text-xs" title={t.sha256 ?? undefined}>
                  {formatBytes(t.size)}
                </TableCell>
                <TableCell>
                  <Badge variant={STATUS_VARIANT[status] ?? "outline"} title={t.error ?? undefined}>
                    {status.toLowerCase().replace("_", " ")}
                  </Badge>
                  {t.error && (
                    <p className="mt-1 max-w-72 text-xs text-destructive">{t.error}</p>
                  )}
                </TableCell>
                <TableCell className="text-xs">{t.by}</TableCell>
                <TableCell className="text-xs whitespace-nowrap">
                  {new Date(t.createdAt).toLocaleString()}
                </TableCell>
                <TableCell>
                  {t.downloadable && (
                    <a
                      href={`/api/v1/transfers/${t.id}/download`}
                      className="text-xs underline underline-offset-2"
                      download
                    >
                      Download
                    </a>
                  )}
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </div>
  );
}
