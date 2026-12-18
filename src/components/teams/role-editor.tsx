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
  createRoleAction,
  deleteRoleAction,
  updateRoleAllowlistAction,
  updateRolePermissionsAction,
  type ActionState,
} from "@/app/_actions/teams";
import { ShieldAlertIcon, TriangleAlertIcon } from "lucide-react";
import { allowlistEscapeWarnings, parsePatternList } from "@/server/modules/approvals/policy";

export interface RoleRow {
  id: string;
  name: string;
  description: string | null;
  permissions: string[];
  /** Glob patterns; empty means unrestricted. */
  commandAllowlist: string[];
  rank: number;
  isSystem: boolean;
  memberCount: number;
}

export interface CatalogueGroup {
  group: string;
  items: {
    key: string;
    label: string;
    description: string;
    sensitive?: boolean;
  }[];
}

function SubmitButton({ label }: { label: string }) {
  const { pending } = useFormStatus();
  return (
    <Button type="submit" disabled={pending}>
      {pending ? "Working…" : label}
    </Button>
  );
}

function RoleCard({
  role,
  catalogue,
  editable,
  onError,
}: {
  role: RoleRow;
  catalogue: CatalogueGroup[];
  editable: boolean;
  onError: (message: string | null) => void;
}) {
  const [selected, setSelected] = useState<string[]>(role.permissions);
  const [pending, startTransition] = useTransition();
  const withStepUp = useStepUp();
  const [saved, setSaved] = useState(false);

  const dirty =
    selected.length !== role.permissions.length ||
    selected.some((p) => !role.permissions.includes(p));

  const toggle = (key: string) =>
    setSelected((prev) =>
      prev.includes(key) ? prev.filter((p) => p !== key) : [...prev, key],
    );

  const save = () =>
    startTransition(async () => {
      const result = await withStepUp(() => updateRolePermissionsAction(role.id, selected));
      onError(result.error ?? null);
      if (result.ok) {
        setSaved(true);
        setTimeout(() => setSaved(false), 2000);
      }
    });

  return (
    <Card>
      <CardHeader className="flex-row items-start justify-between space-y-0 gap-3">
        <div className="min-w-0">
          <CardTitle className="flex items-center gap-2 text-base">
            {role.name}
            {role.isSystem && <Badge variant="secondary">system</Badge>}
            <Badge variant="outline">rank {role.rank}</Badge>
          </CardTitle>
          {role.description && (
            <p className="mt-1 text-sm text-muted-foreground">
              {role.description}
            </p>
          )}
          <p className="mt-1 text-xs text-muted-foreground">
            {role.memberCount} member{role.memberCount === 1 ? "" : "s"} ·{" "}
            {selected.length} permission{selected.length === 1 ? "" : "s"}
          </p>
        </div>
        <div className="flex shrink-0 gap-2">
          {editable && dirty && (
            <Button size="sm" onClick={save} disabled={pending}>
              Save
            </Button>
          )}
          {saved && (
            <span className="self-center text-xs text-emerald-600">Saved</span>
          )}
          {editable && !role.isSystem && role.memberCount === 0 && (
            <Button
              size="sm"
              variant="outline"
              disabled={pending}
              onClick={() =>
                startTransition(async () => {
                  const result = await withStepUp(() => deleteRoleAction(role.id));
                  onError(result.error ?? null);
                })
              }
            >
              Delete
            </Button>
          )}
        </div>
      </CardHeader>
      <CardContent>
        <div className="grid gap-5 md:grid-cols-3">
          {catalogue.map((group) => (
            <div key={group.group} className="space-y-2">
              <p className="text-xs font-semibold uppercase text-muted-foreground">
                {group.group}
              </p>
              {group.items.map((item) => {
                const checked = selected.includes(item.key);
                return (
                  <label
                    key={item.key}
                    className={`flex items-start gap-2 rounded-md p-1.5 text-sm ${
                      editable ? "cursor-pointer hover:bg-accent/50" : "opacity-70"
                    }`}
                  >
                    <Checkbox
                      checked={checked}
                      disabled={!editable}
                      onCheckedChange={() => toggle(item.key)}
                      className="mt-0.5"
                    />
                    <span className="min-w-0">
                      <span className="flex items-center gap-1.5 font-medium">
                        {item.label}
                        {item.sensitive && (
                          <ShieldAlertIcon className="size-3.5 text-amber-600" />
                        )}
                      </span>
                      <span className="block text-xs text-muted-foreground">
                        {item.description}
                      </span>
                    </span>
                  </label>
                );
              })}
            </div>
          ))}
        </div>
        <AllowlistEditor role={role} editable={editable} onError={onError} />
      </CardContent>
    </Card>
  );
}

function AllowlistEditor({
  role,
  editable,
  onError,
}: {
  role: RoleRow;
  editable: boolean;
  onError: (message: string | null) => void;
}) {
  const initial = role.commandAllowlist.join("\n");
  const [text, setText] = useState(initial);
  const [pending, startTransition] = useTransition();
  const withStepUp = useStepUp();
  const [saved, setSaved] = useState(false);

  const save = () =>
    startTransition(async () => {
      const result = await withStepUp(() => updateRoleAllowlistAction(role.id, text));
      onError(result.error ?? null);
      if (result.ok) {
        setSaved(true);
        setTimeout(() => setSaved(false), 2000);
      }
    });

  // Recomputed as the text changes; the save returns the same list.
  const warnings = allowlistEscapeWarnings(parsePatternList(text));

  // Read-only roles with no allowlist have nothing worth showing.
  if (!editable && role.commandAllowlist.length === 0) return null;

  return (
    <div className="mt-5 space-y-2 border-t pt-4">
      <div className="flex items-center justify-between gap-2">
        <label
          htmlFor={`allowlist-${role.id}`}
          className="text-sm font-medium"
        >
          Command allowlist
          {role.commandAllowlist.length > 0 && (
            <Badge variant="outline" className="ml-2">
              {role.commandAllowlist.length} pattern
              {role.commandAllowlist.length === 1 ? "" : "s"}
            </Badge>
          )}
        </label>
        <div className="flex items-center gap-2">
          {saved && <span className="text-xs text-emerald-600">Saved</span>}
          {editable && text !== initial && (
            <Button size="sm" onClick={save} disabled={pending}>
              Save allowlist
            </Button>
          )}
        </div>
      </div>
      <textarea
        id={`allowlist-${role.id}`}
        value={text}
        onChange={(e) => setText(e.target.value)}
        readOnly={!editable}
        rows={Math.min(8, Math.max(3, role.commandAllowlist.length + 1))}
        spellCheck={false}
        placeholder={"uptime\nsystemctl status *\njournalctl -u * -n *"}
        className="w-full rounded-lg border border-input bg-transparent px-2.5 py-1.5 font-mono text-sm outline-none placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 read-only:opacity-70 dark:bg-input/30"
      />
      {warnings.length > 0 && (
        <div className="space-y-1.5 rounded-md border border-amber-500/40 bg-amber-500/5 p-3 text-sm">
          <p className="flex items-center gap-1.5 font-medium">
            <TriangleAlertIcon className="size-4 text-amber-600" />
            {warnings.length === 1 ? "This entry lets" : "These entries let"} the
            role escape the allowlist
          </p>
          <ul className="space-y-1">
            {warnings.map((w) => (
              <li key={w.pattern}>
                <code className="font-mono">{w.pattern}</code>
                <span className="text-muted-foreground">: {w.reason}.</span>
              </li>
            ))}
          </ul>
          <p className="text-xs text-muted-foreground">
            The allowlist matches command text only, and commands run as root.
            List exact commands (<code>find /var/log -name syslog</code>), not
            wildcards after a tool that can run other programs. You can still
            save it.
          </p>
        </div>
      )}
      <p className="text-xs text-muted-foreground">
        One pattern per line. When the list is not empty, members with this
        role can only run commands that match a pattern in full, from the
        console, the API or a schedule. <code>*</code> matches any text except
        shell operators (<code>; &amp; | &lt; &gt; $ ` ( )</code>), so{" "}
        <code>systemctl status *</code> cannot be chained into a second
        command. <code>?</code> matches one character. A role with an
        allowlist also cannot open terminals or send or fetch files, which
        would escape it. Leave it empty for no restriction.
      </p>
    </div>
  );
}

export function RoleEditor({
  roles,
  catalogue,
  currentRank,
  canManage,
}: {
  roles: RoleRow[];
  catalogue: CatalogueGroup[];
  currentRank: number;
  canManage: boolean;
}) {
  const withStepUp = useStepUp();
  const [createState, createFormAction] = useActionState<ActionState, FormData>(
    (prev, formData) => withStepUp(() => createRoleAction(prev, formData)),
    {},
  );
  const [error, setError] = useState<string | null>(null);

  return (
    <div className="space-y-6">
      {error && (
        <p className="rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive">
          {error}
        </p>
      )}

      {canManage && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Create a role</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <form action={createFormAction} className="space-y-3">
              <div className="flex flex-wrap gap-2">
                <Input
                  name="name"
                  placeholder="Role name (e.g. On-call engineer)"
                  required
                  className="max-w-xs"
                />
                <Input
                  name="description"
                  placeholder="What is it for? (optional)"
                  className="max-w-sm"
                />
                <Input
                  name="rank"
                  type="number"
                  min={1}
                  max={currentRank - 1}
                  defaultValue={Math.max(1, Math.min(20, currentRank - 1))}
                  className="w-24"
                  aria-label="Rank"
                />
                <SubmitButton label="Create role" />
              </div>
              <div className="grid gap-5 md:grid-cols-3">
                {catalogue.map((group) => (
                  <div key={group.group} className="space-y-2">
                    <p className="text-xs font-semibold uppercase text-muted-foreground">
                      {group.group}
                    </p>
                    {group.items.map((item) => (
                      <label
                        key={item.key}
                        className="flex cursor-pointer items-start gap-2 rounded-md p-1.5 text-sm hover:bg-accent/50"
                      >
                        <Checkbox
                          name="permissions"
                          value={item.key}
                          className="mt-0.5"
                        />
                        <span className="min-w-0">
                          <span className="flex items-center gap-1.5 font-medium">
                            {item.label}
                            {item.sensitive && (
                              <ShieldAlertIcon className="size-3.5 text-amber-600" />
                            )}
                          </span>
                          <span className="block text-xs text-muted-foreground">
                            {item.description}
                          </span>
                        </span>
                      </label>
                    ))}
                  </div>
                ))}
              </div>
            </form>
            {createState.error && (
              <p className="text-sm text-destructive">{createState.error}</p>
            )}
            <p className="text-xs text-muted-foreground">
              Rank decides authority. You can only create, assign or edit roles
              ranked below your own ({currentRank}).
            </p>
          </CardContent>
        </Card>
      )}

      {roles.map((role) => (
        <RoleCard
          key={role.id}
          role={role}
          catalogue={catalogue}
          // Owner keeps every permission by definition, and nobody may edit a
          // role at or above their own rank.
          editable={canManage && role.rank < currentRank && role.name !== "Owner"}
          onError={setError}
        />
      ))}
    </div>
  );
}
