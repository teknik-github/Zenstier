"use client";

import { useStepUp } from "@/components/security/step-up";
import { useActionState, useState, useTransition } from "react";
import { useFormStatus } from "react-dom";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  createApiTokenAction,
  revokeApiTokenAction,
  type CreateApiTokenState,
} from "@/app/_actions/api-tokens";

export interface ApiTokenRow {
  id: string;
  name: string;
  tokenPrefix: string;
  permissions: string[];
  createdBy: string;
  createdAt: string;
  expiresAt: string | null;
  lastUsedAt: string | null;
  revokedAt: string | null;
  /** Addresses/CIDRs the token is limited to. Empty: wherever the team allows. */
  allowedCidrs: string[];
  lastUsedIp: string | null;
}

export interface GrantablePermission {
  key: string;
  label: string;
  description: string;
  /** False when the current member does not hold it themselves. */
  held: boolean;
}

const EXPIRY = { "30": "30 days", "90": "90 days", "365": "1 year", never: "Never" };

function CreateButton() {
  const { pending } = useFormStatus();
  return (
    <Button type="submit" disabled={pending}>
      {pending ? "Creating…" : "Create token"}
    </Button>
  );
}

function NewToken({ token }: { token: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="space-y-2 rounded-lg border border-amber-500/40 bg-amber-500/5 p-4">
      <p className="text-sm font-medium">
        Copy this token now. It is shown only once.
      </p>
      <div className="flex gap-2">
        <code className="flex-1 overflow-x-auto rounded bg-muted px-2 py-1.5 text-xs">
          {token}
        </code>
        <Button
          size="sm"
          variant="outline"
          onClick={async () => {
            await navigator.clipboard.writeText(token);
            setCopied(true);
          }}
        >
          {copied ? "Copied" : "Copy"}
        </Button>
      </div>
      <p className="text-xs text-muted-foreground">
        Send it as <code>Authorization: Bearer &lt;token&gt;</code>.
      </p>
    </div>
  );
}

function status(t: ApiTokenRow) {
  if (t.revokedAt) return <Badge variant="outline">revoked</Badge>;
  if (t.expiresAt && new Date(t.expiresAt) <= new Date()) {
    return <Badge variant="outline">expired</Badge>;
  }
  return <Badge variant="secondary">active</Badge>;
}

export function ApiTokens({
  tokens,
  grantable,
  baseUrl,
  canRestrictByIp,
}: {
  tokens: ApiTokenRow[];
  grantable: GrantablePermission[];
  baseUrl: string;
  /** False while the server cannot verify client addresses (no TRUSTED_PROXIES). */
  canRestrictByIp: boolean;
}) {
  const withStepUp = useStepUp();
  const [state, formAction] = useActionState<CreateApiTokenState, FormData>(
    (prev, formData) => withStepUp(() => createApiTokenAction(prev, formData)),
    {},
  );
  const [expiry, setExpiry] = useState<keyof typeof EXPIRY>("90");
  const [pending, startTransition] = useTransition();
  const [revokeError, setRevokeError] = useState<string | null>(null);

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Create a token</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <form action={formAction} className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <Input
                name="name"
                placeholder="Name (e.g. deploy pipeline)"
                required
                maxLength={80}
                className="max-w-xs"
              />
              <Select
                name="expiresInDays"
                value={expiry}
                items={EXPIRY}
                onValueChange={(v) => v && setExpiry(v as keyof typeof EXPIRY)}
              >
                <SelectTrigger className="w-40" size="sm">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {Object.entries(EXPIRY).map(([value, label]) => (
                    <SelectItem key={value} value={value}>
                      Expires: {label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <fieldset className="space-y-2">
              <legend className="text-sm font-medium">Permissions</legend>
              {grantable.map((p) => (
                <label
                  key={p.key}
                  className={`flex items-start gap-2 text-sm ${p.held ? "" : "opacity-50"}`}
                >
                  <Checkbox
                    name="permissions"
                    value={p.key}
                    disabled={!p.held}
                    className="mt-0.5"
                  />
                  <span>
                    <span className="font-medium">{p.label}</span>{" "}
                    <code className="text-xs text-muted-foreground">{p.key}</code>
                    <span className="block text-xs text-muted-foreground">
                      {p.held
                        ? p.description
                        : "You do not hold this permission, so you cannot grant it."}
                    </span>
                  </span>
                </label>
              ))}
            </fieldset>

            <div className="space-y-1.5">
              <label htmlFor="token-cidrs" className="block text-sm font-medium">
                Allowed addresses <span className="font-normal text-muted-foreground">(optional)</span>
              </label>
              <textarea
                id="token-cidrs"
                name="allowedCidrs"
                rows={2}
                spellCheck={false}
                disabled={!canRestrictByIp}
                placeholder={"203.0.113.10\n2001:db8:42::/48"}
                className="w-full max-w-md rounded-lg border border-input bg-transparent px-2.5 py-1.5 font-mono text-sm outline-none placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 disabled:opacity-50 dark:bg-input/30"
              />
              <p className="text-xs text-muted-foreground">
                {canRestrictByIp
                  ? "Addresses or CIDR ranges, one per line. The token then works only from these, and always only from where the team allows. Leave empty for no extra restriction."
                  : "Unavailable: the server cannot verify client addresses until its administrator sets TRUSTED_PROXIES."}
              </p>
            </div>

            <CreateButton />
          </form>

          {state.error && (
            <p role="alert" className="text-sm text-destructive">
              {state.error}
            </p>
          )}
          {state.ok && state.token && <NewToken token={state.token} />}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Tokens ({tokens.length})</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          {revokeError && (
            <p role="alert" className="text-sm text-destructive">
              {revokeError}
            </p>
          )}
          {tokens.length === 0 && (
            <p className="text-sm text-muted-foreground">No tokens yet.</p>
          )}
          {tokens.map((t) => (
            <div
              key={t.id}
              className="flex flex-wrap items-center gap-3 rounded-lg border p-3"
            >
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex items-center gap-2">
                  <p className="font-medium">{t.name}</p>
                  {status(t)}
                </div>
                <p className="text-xs text-muted-foreground">
                  <code>{t.tokenPrefix}…</code> · {t.permissions.join(", ")} · by{" "}
                  {t.createdBy}
                </p>
                <p className="text-xs text-muted-foreground">
                  created {new Date(t.createdAt).toLocaleDateString()}
                  {t.expiresAt &&
                    ` · expires ${new Date(t.expiresAt).toLocaleDateString()}`}
                  {` · last used ${t.lastUsedAt ? new Date(t.lastUsedAt).toLocaleString() : "never"}`}
                  {t.lastUsedAt && t.lastUsedIp && ` from ${t.lastUsedIp}`}
                </p>
                <p className="text-xs text-muted-foreground">
                  {t.allowedCidrs.length > 0 ? (
                    <>
                      only from{" "}
                      {t.allowedCidrs.map((c, i) => (
                        <span key={c}>
                          {i > 0 && ", "}
                          <code>{c}</code>
                        </span>
                      ))}
                    </>
                  ) : (
                    "from any address the team allows"
                  )}
                </p>
              </div>
              {!t.revokedAt && (
                <Button
                  size="sm"
                  variant="destructive"
                  disabled={pending}
                  onClick={() =>
                    startTransition(async () => {
                      setRevokeError(null);
                      const r = await revokeApiTokenAction(t.id);
                      if (!r.ok) setRevokeError(r.error ?? "Could not revoke");
                    })
                  }
                >
                  Revoke
                </Button>
              )}
            </div>
          ))}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Using the API</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <p className="text-muted-foreground">
            A token acts for this team, with the permissions above and never
            more than its creator currently holds. Commands it runs are
            recorded in the audit log under the creator, marked &ldquo;via
            API&rdquo;.
          </p>
          <pre className="overflow-x-auto rounded-md bg-muted p-3 text-xs">{`# List devices
curl -H "Authorization: Bearer $ZENSTIER_TOKEN" ${baseUrl}/api/v1/devices

# Run a command, then poll the batch until "finished" is true
curl -X POST -H "Authorization: Bearer $ZENSTIER_TOKEN" \\
     -H "Content-Type: application/json" \\
     -d '{"command":"uptime","deviceIds":["dev-…"]}' \\
     ${baseUrl}/api/v1/commands
curl -H "Authorization: Bearer $ZENSTIER_TOKEN" ${baseUrl}/api/v1/batches/<batchId>`}</pre>
          <p className="text-xs text-muted-foreground">
            Endpoints: <code>GET /api/v1/devices</code>,{" "}
            <code>GET /api/v1/devices/&#123;deviceId&#125;</code>,{" "}
            <code>POST /api/v1/commands</code> (body: <code>command</code>,{" "}
            <code>deviceIds</code> or <code>groupId</code>, optional{" "}
            <code>timeoutMs</code>, <code>broadcast</code>, <code>reason</code>),{" "}
            <code>GET /api/v1/commands/&#123;commandId&#125;</code>,{" "}
            <code>GET /api/v1/batches/&#123;batchId&#125;</code>,{" "}
            <code>GET /api/v1/approvals/&#123;requestId&#125;</code> (when the
            team&apos;s approval policy holds a command, the dispatch returns{" "}
            <code>status: &quot;pending_approval&quot;</code>),{" "}
            <code>GET /api/v1/audit</code> (optional <code>since</code>,{" "}
            <code>until</code>, <code>action</code>, <code>actor</code>,{" "}
            <code>order</code>, <code>limit</code>; follow{" "}
            <code>nextCursor</code> with <code>cursor</code>). 120 requests
            per minute per token; commands also count against your own command
            rate limit.
          </p>
        </CardContent>
      </Card>
    </div>
  );
}
