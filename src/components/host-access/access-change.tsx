"use client";

import { useState, useTransition, type ReactNode } from "react";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { ApprovalHeldNotice } from "@/components/approvals/approval-held-notice";
import { addKeyAction, type HostAccessActionResult } from "@/app/_actions/host-access";
import { parsePublicKey } from "@/lib/host-access";

export interface Confirmations {
  root?: boolean;
  lastKey?: boolean;
}

interface Outcome {
  result: HostAccessActionResult;
  what: string;
}

interface Pending {
  root: string[];
  lastKey: string[];
  what: string;
  retry: (c: Confirmations) => void;
}

/**
 * Runs a host access action. When the server answers that the change needs
 * confirming (root, or an account's last key), shows why and re-sends with
 * the confirmation only once the member agrees.
 */
export function useAccessChange() {
  const [pending, start] = useTransition();
  const [outcome, setOutcome] = useState<Outcome | null>(null);
  const [confirming, setConfirming] = useState<Pending | null>(null);

  const run = (
    what: string,
    call: (confirm: Confirmations) => Promise<HostAccessActionResult>,
    after?: () => void,
    confirm: Confirmations = {},
  ) => {
    setConfirming(null);
    start(async () => {
      const result = await call(confirm);
      if (!result.ok && result.confirm) {
        setConfirming({
          ...result.confirm,
          what,
          retry: (c) => run(what, call, after, { ...confirm, ...c }),
        });
        return;
      }
      setOutcome({ result, what });
      if (result.ok) after?.();
    });
  };

  const dialog = confirming ? (
    <ConfirmDialog pending={confirming} busy={pending} onCancel={() => setConfirming(null)} />
  ) : null;

  return { pending, outcome, run, dialog, clear: () => setOutcome(null) };
}

function ConfirmDialog({ pending, busy, onCancel }: { pending: Pending; busy: boolean; onCancel: () => void }) {
  return (
    <Dialog open onOpenChange={(open) => !open && onCancel()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Are you sure?</DialogTitle>
          <DialogDescription>{pending.what}</DialogDescription>
        </DialogHeader>
        <div className="space-y-3 text-sm">
          {pending.root.length > 0 && (
            <div>
              <p className="font-medium text-destructive">This changes root access on:</p>
              <p className="font-mono text-xs">{pending.root.join(", ")}</p>
            </div>
          )}
          {pending.lastKey.length > 0 && (
            <div>
              <p className="font-medium text-destructive">
                This removes the last SSH key of these accounts, so key logins to them stop working:
              </p>
              <p className="font-mono text-xs">{pending.lastKey.join(", ")}</p>
            </div>
          )}
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onCancel} disabled={busy}>
            Cancel
          </Button>
          <Button
            variant="destructive"
            disabled={busy}
            onClick={() => pending.retry({ root: pending.root.length > 0, lastKey: pending.lastKey.length > 0 })}
          >
            {busy ? "Sending…" : "Yes, continue"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function OutcomeNotice({ outcome, names }: { outcome: Outcome | null; names?: Record<string, string> }) {
  if (!outcome) return null;
  const { result, what } = outcome;
  if (!result.ok) {
    return (
      <p role="alert" className="text-sm text-destructive">
        {result.error ?? "The change could not be sent"}
      </p>
    );
  }
  return (
    <div className="space-y-2">
      {result.approvals.map((held) => (
        <ApprovalHeldNotice key={held.requestId} held={held} what={what} />
      ))}
      {result.dispatched.length > 0 && (
        <p role="status" className="text-sm text-muted-foreground">
          Sent to {result.dispatched.length} device{result.dispatched.length === 1 ? "" : "s"}: {result.description}.
          Output is in the command history; the inventory refreshes when each device has applied it.
        </p>
      )}
      {result.skipped.map((s) => (
        <p key={`${s.deviceId}-${s.reason}`} role="alert" className="text-sm text-destructive">
          Not sent to {names?.[s.deviceId] ?? s.deviceId}: {s.reason}
        </p>
      ))}
    </div>
  );
}

export function Check({
  checked,
  onChange,
  children,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  children: ReactNode;
}) {
  return (
    <label className="flex items-start gap-2 text-sm">
      <Checkbox checked={checked} onCheckedChange={(v) => onChange(v === true)} className="mt-0.5" />
      <span>{children}</span>
    </label>
  );
}

const textareaClass =
  "w-full rounded-md border border-input bg-transparent px-2 py-1.5 font-mono text-xs outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50";

export interface AddTarget {
  deviceId: string;
  name: string;
  online: boolean;
}

/**
 * Paste a public key, pick the account and (on the fleet page) the devices,
 * and choose restrictions. The key is parsed here for the message and again
 * on the server, which builds the line from validated parts only.
 */
export function AddKeyDialog({
  devices,
  users,
  defaultUser = "",
  onClose,
}: {
  /** One device (the device page) or a choice (the fleet page). */
  devices: AddTarget[];
  /** Account names to suggest. */
  users: string[];
  defaultUser?: string;
  onClose: () => void;
}) {
  const change = useAccessChange();
  const [user, setUser] = useState(defaultUser);
  const [text, setText] = useState("");
  const [selected, setSelected] = useState<Set<string>>(
    () => new Set(devices.length === 1 ? [devices[0]!.deviceId] : []),
  );
  const [restrict, setRestrict] = useState(false);
  const [noPty, setNoPty] = useState(false);
  const [noForwarding, setNoForwarding] = useState(false);
  const [from, setFrom] = useState("");
  const [reason, setReason] = useState("");

  const parsed = text.trim() ? parsePublicKey(text) : null;
  const isRoot = user.trim() === "root";
  const names = Object.fromEntries(devices.map((d) => [d.deviceId, d.name]));

  const submit = () => {
    const deviceIds = [...selected];
    const what = `Adding a key to ${user} on ${deviceIds.length} device${deviceIds.length === 1 ? "" : "s"}`;
    change.run(what, (confirm) =>
      addKeyAction({
        deviceIds,
        user: user.trim(),
        publicKey: text.trim(),
        options: {
          from: from
            .split(/[\s,]+/)
            .map((s) => s.trim())
            .filter(Boolean),
          restrict,
          noPty,
          noPortForwarding: noForwarding,
          noAgentForwarding: noForwarding,
          noX11Forwarding: noForwarding,
        },
        confirm,
        reason: reason.trim() || undefined,
      }),
    );
  };

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>Add an SSH key</DialogTitle>
          <DialogDescription>
            Appends the key to the account&apos;s authorized keys file (the first AuthorizedKeysFile sshd uses),
            creating ~/.ssh if needed. Anyone holding the private key can then log in as that account.
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <div className="space-y-1">
            <label htmlFor="ha-user" className="block text-xs text-muted-foreground">
              Account
            </label>
            <Input
              id="ha-user"
              value={user}
              onChange={(e) => setUser(e.target.value)}
              list="ha-users"
              placeholder="e.g. deploy"
              className="h-8 w-56"
              autoComplete="off"
            />
            <datalist id="ha-users">
              {users.map((u) => (
                <option key={u} value={u} />
              ))}
            </datalist>
            {isRoot && (
              <p className="text-xs text-destructive">
                This grants root login to whoever holds the key. You will be asked to confirm.
              </p>
            )}
          </div>
          <div className="space-y-1">
            <label htmlFor="ha-key" className="block text-xs text-muted-foreground">
              Public key (the contents of id_ed25519.pub or similar)
            </label>
            <textarea
              id="ha-key"
              value={text}
              onChange={(e) => setText(e.target.value)}
              rows={4}
              maxLength={4000}
              placeholder="ssh-ed25519 AAAAC3Nza… alice@laptop"
              className={textareaClass}
            />
            {parsed && !parsed.ok && <p className="text-xs text-destructive">{parsed.error}</p>}
            {parsed?.ok && (
              <p className="text-xs text-muted-foreground">
                {parsed.key.keyType}
                {parsed.key.comment ? ` · ${parsed.key.comment}` : ""}
              </p>
            )}
          </div>
          <div className="space-y-2">
            <p className="text-xs text-muted-foreground">Restrictions (optional)</p>
            <Check checked={restrict} onChange={setRestrict}>
              restrict: no forwarding, no terminal, no ~/.ssh/rc
            </Check>
            {!restrict && (
              <>
                <Check checked={noForwarding} onChange={setNoForwarding}>
                  No port, agent or X11 forwarding
                </Check>
                <Check checked={noPty} onChange={setNoPty}>
                  No terminal (no-pty)
                </Check>
              </>
            )}
            <Input
              value={from}
              onChange={(e) => setFrom(e.target.value)}
              placeholder="Only from (addresses, CIDRs or host patterns, comma-separated)"
              className="h-8"
              aria-label="Only from these sources"
            />
          </div>
          {devices.length > 1 && (
            <div className="space-y-1">
              <div className="flex items-center justify-between">
                <p className="text-xs text-muted-foreground">Devices ({selected.size} selected)</p>
                <Button
                  size="xs"
                  variant="ghost"
                  onClick={() =>
                    setSelected(
                      selected.size === devices.filter((d) => d.online).length
                        ? new Set()
                        : new Set(devices.filter((d) => d.online).map((d) => d.deviceId)),
                    )
                  }
                >
                  {selected.size ? "Clear" : "All online"}
                </Button>
              </div>
              <div className="max-h-48 space-y-1 overflow-y-auto rounded-md border p-2">
                {devices.map((d) => (
                  <Check
                    key={d.deviceId}
                    checked={selected.has(d.deviceId)}
                    onChange={(v) => {
                      const next = new Set(selected);
                      if (v) next.add(d.deviceId);
                      else next.delete(d.deviceId);
                      setSelected(next);
                    }}
                  >
                    {d.name}
                    {!d.online && <span className="ml-1 text-xs text-muted-foreground">offline</span>}
                  </Check>
                ))}
              </div>
            </div>
          )}
          <Input
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder="Reason (shown to approvers if the change is held)"
            className="h-8"
            maxLength={500}
          />
          <OutcomeNotice outcome={change.outcome} names={names} />
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={change.pending}>
            {change.outcome?.result.ok ? "Close" : "Cancel"}
          </Button>
          <Button
            onClick={submit}
            disabled={change.pending || !parsed?.ok || !user.trim() || selected.size === 0}
          >
            {change.pending ? "Sending…" : "Add key"}
          </Button>
        </DialogFooter>
        {change.dialog}
      </DialogContent>
    </Dialog>
  );
}
