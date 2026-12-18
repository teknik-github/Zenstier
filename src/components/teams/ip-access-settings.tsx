"use client";

import { useStepUp } from "@/components/security/step-up";
import { useActionState, useState } from "react";
import { useFormStatus } from "react-dom";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  updateTeamIpPolicyAction,
  type IpPolicyState,
} from "@/app/_actions/access";

const TEXTAREA =
  "w-full max-w-xl rounded-lg border border-input bg-transparent px-2.5 py-1.5 font-mono text-sm outline-none placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 read-only:opacity-70 dark:bg-input/30";

function SaveButton() {
  const { pending } = useFormStatus();
  return (
    <Button type="submit" disabled={pending}>
      {pending ? "Saving…" : "Save restrictions"}
    </Button>
  );
}

export function IpAccessSettings({
  allowlist,
  blocklist,
  currentIp,
  canVerify,
  canManage,
}: {
  allowlist: string[];
  blocklist: string[];
  /** The viewer's address as the server sees it; null when unknown. */
  currentIp: string | null;
  /** False while TRUSTED_PROXIES is unset: an allowlist would admit nobody. */
  canVerify: boolean;
  canManage: boolean;
}) {
  const withStepUp = useStepUp();
  const [state, formAction] = useActionState<IpPolicyState, FormData>(
    (prev, formData) => withStepUp(() => updateTeamIpPolicyAction(prev, formData)),
    {},
  );
  // Controlled, so a refused save keeps what was typed (React resets
  // uncontrolled fields after every action).
  const [allow, setAllow] = useState(allowlist.join("\n"));
  const [block, setBlock] = useState(blocklist.join("\n"));

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">IP restrictions</CardTitle>
      </CardHeader>
      <CardContent>
        <form action={formAction} className="space-y-4">
          <p className="text-sm text-muted-foreground">
            Limit where members and API tokens can use this team from. With
            an empty allowlist any address may connect. Everyone is covered,
            Owners included; if a list ever locks everyone out, a server
            administrator can clear it with <code>pnpm access:reset</code>.
            Devices have their own source-address lists, set per device and
            as a team default below.
          </p>
          <p className="text-sm">
            Your address as the server sees it:{" "}
            <code className="rounded bg-muted px-1.5 py-0.5">{currentIp ?? "unknown"}</code>
            {!canVerify && (
              <span className="text-muted-foreground"> (unverified)</span>
            )}
          </p>
          {!canVerify && (
            <p className="text-sm text-amber-600 dark:text-amber-400">
              This server cannot verify client addresses because
              TRUSTED_PROXIES is not set, so an allowlist cannot be saved.
              Blocklists still apply.
            </p>
          )}

          <div className="grid gap-4 md:grid-cols-2">
            <div className="space-y-1.5">
              <label htmlFor="ip-allowlist" className="block text-sm font-medium">
                Allowed addresses
              </label>
              <textarea
                id="ip-allowlist"
                name="allowlist"
                value={allow}
                onChange={(e) => setAllow(e.target.value)}
                placeholder={"203.0.113.0/24\n2001:db8:42::/48   # office"}
                readOnly={!canManage}
                rows={5}
                spellCheck={false}
                className={TEXTAREA}
              />
            </div>
            <div className="space-y-1.5">
              <label htmlFor="ip-blocklist" className="block text-sm font-medium">
                Blocked addresses
              </label>
              <textarea
                id="ip-blocklist"
                name="blocklist"
                value={block}
                onChange={(e) => setBlock(e.target.value)}
                placeholder="198.51.100.23"
                readOnly={!canManage}
                rows={5}
                spellCheck={false}
                className={TEXTAREA}
              />
            </div>
          </div>
          <p className="text-xs text-muted-foreground">
            IPv4 or IPv6 addresses and CIDR ranges, one per line or separated
            by commas; <code>#</code> starts a comment. The blocklist wins over
            the allowlist. Pages already open keep their live updates until
            they reconnect.
          </p>

          {state.needsConfirmation && (
            <label className="flex items-start gap-2 text-sm text-destructive">
              <Checkbox name="confirmLockout" value="on" className="mt-0.5" />
              I understand this locks me out of this team from my current
              address.
            </label>
          )}

          {canManage ? (
            <SaveButton />
          ) : (
            <p className="text-xs text-muted-foreground">
              Your role cannot change team settings.
            </p>
          )}
          {state.error && (
            <p role="alert" className="text-sm text-destructive">
              {state.error}
            </p>
          )}
          {state.ok && <p className="text-sm text-emerald-600">Saved.</p>}
        </form>
      </CardContent>
    </Card>
  );
}
