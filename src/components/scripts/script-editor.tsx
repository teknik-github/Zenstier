"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import { useFormStatus } from "react-dom";
import { Button } from "@/components/ui/button";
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
  createScriptAction,
  updateScriptAction,
  type ScriptFormState,
} from "@/app/_actions/scripts";
import {
  MAX_BODY_LENGTH,
  PARAM_NAME_PATTERN,
  PARAM_TYPES,
  envNameFor,
  type Interpreter,
  type ParamType,
  type ScriptParam,
} from "@/lib/scripts";
import { PlusIcon, TrashIcon } from "lucide-react";

export const TEXTAREA_CLASS =
  "w-full min-w-0 rounded-lg border border-input bg-transparent px-2.5 py-2 font-mono text-xs leading-relaxed outline-none transition-colors placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 dark:bg-input/30";

export interface ScriptEditorInitial {
  scriptId: string;
  baseVersion: number;
  name: string;
  description: string | null;
  interpreter: Interpreter;
  body: string;
  parameters: ScriptParam[];
}

/** Editable form of a parameter: every field is text until it is saved. */
interface ParamDraft {
  key: number;
  name: string;
  type: ParamType;
  description: string;
  required: boolean;
  default: string;
  pattern: string;
  maxLength: string;
  options: string;
}

const TYPE_LABELS: Record<ParamType, string> = {
  string: "Text",
  number: "Number",
  boolean: "Yes / no",
  enum: "Choice",
};

const INTERPRETER_LABELS: Record<Interpreter, string> = {
  sh: "sh (POSIX)",
  bash: "bash",
};

const NO_DEFAULT = "__none__";
const BOOLEAN_DEFAULTS = { [NO_DEFAULT]: "No default", true: "true", false: "false" };

function toDraft(p: ScriptParam, key: number): ParamDraft {
  return {
    key,
    name: p.name,
    type: p.type,
    description: p.description ?? "",
    required: p.required,
    default: p.default === undefined ? "" : String(p.default),
    pattern: p.type === "string" ? (p.pattern ?? "") : "",
    maxLength: p.type === "string" && p.maxLength ? String(p.maxLength) : "",
    options: p.type === "enum" ? p.options.join(", ") : "",
  };
}

/**
 * Turns drafts into definitions for the server, which validates them with
 * scriptParamsSchema. Blank fields are omitted rather than sent as "".
 */
function toDefinition(d: ParamDraft): Record<string, unknown> {
  const base = {
    name: d.name.trim(),
    type: d.type,
    description: d.description.trim() || undefined,
    required: d.required,
  };
  const dflt = d.default.trim() === "" ? undefined : d.default;
  switch (d.type) {
    case "string":
      return {
        ...base,
        default: dflt,
        pattern: d.pattern.trim() || undefined,
        maxLength: d.maxLength.trim() ? Number(d.maxLength) : undefined,
      };
    case "number":
      return { ...base, default: dflt === undefined ? undefined : Number(dflt) };
    case "boolean":
      return { ...base, default: dflt === undefined ? undefined : dflt === "true" };
    case "enum":
      return {
        ...base,
        options: d.options
          .split(",")
          .map((o) => o.trim())
          .filter(Boolean),
        default: dflt?.trim(),
      };
  }
}

function SaveButton({ label }: { label: string }) {
  const { pending } = useFormStatus();
  return (
    <Button type="submit" disabled={pending}>
      {pending ? "Saving…" : label}
    </Button>
  );
}

export function ScriptEditor({ initial }: { initial?: ScriptEditorInitial }) {
  const router = useRouter();
  const editing = Boolean(initial);
  const [state, formAction] = React.useActionState<ScriptFormState, FormData>(
    editing ? updateScriptAction : createScriptAction,
    {},
  );

  const nextKey = React.useRef(initial?.parameters.length ?? 0);
  const [interpreter, setInterpreter] = React.useState<Interpreter>(initial?.interpreter ?? "bash");
  const [body, setBody] = React.useState(initial?.body ?? "");
  const [params, setParams] = React.useState<ParamDraft[]>(
    () => initial?.parameters.map(toDraft) ?? [],
  );

  React.useEffect(() => {
    if (!editing && state.ok && state.scriptId) {
      router.push(`/dashboard/scripts/${state.scriptId}`);
    }
  }, [editing, state, router]);

  const update = (key: number, patch: Partial<ParamDraft>) =>
    setParams((prev) => prev.map((p) => (p.key === key ? { ...p, ...patch } : p)));

  const addParam = () =>
    setParams((prev) => [
      ...prev,
      {
        key: nextKey.current++,
        name: "",
        type: "string",
        description: "",
        required: false,
        default: "",
        pattern: "",
        maxLength: "",
        options: "",
      },
    ]);

  return (
    <form action={formAction} className="space-y-5">
      {initial && (
        <>
          <input type="hidden" name="scriptId" value={initial.scriptId} />
          <input type="hidden" name="baseVersion" value={initial.baseVersion} />
        </>
      )}
      <input
        type="hidden"
        name="parameters"
        value={JSON.stringify(params.map(toDefinition))}
      />

      <div className="grid gap-3 sm:grid-cols-[minmax(0,16rem)_minmax(0,1fr)_auto]">
        <label className="space-y-1">
          <span className="text-xs font-medium text-muted-foreground">Name</span>
          <Input
            name="name"
            defaultValue={initial?.name}
            placeholder="restart-nginx"
            required
            maxLength={64}
            title="Letters, digits, dots, dashes and underscores, no spaces"
            className="font-mono"
          />
        </label>
        <label className="space-y-1">
          <span className="text-xs font-medium text-muted-foreground">Description</span>
          <Input
            name="description"
            defaultValue={initial?.description ?? ""}
            placeholder="What it does and when to use it"
            maxLength={500}
          />
        </label>
        <div className="space-y-1">
          <span className="text-xs font-medium text-muted-foreground">Interpreter</span>
          <Select
            name="interpreter"
            value={interpreter}
            items={INTERPRETER_LABELS}
            onValueChange={(v) => v && setInterpreter(v as Interpreter)}
          >
            <SelectTrigger className="w-36">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="bash">bash</SelectItem>
              <SelectItem value="sh">sh (POSIX)</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </div>

      <label className="block space-y-1">
        <span className="flex items-baseline justify-between text-xs font-medium text-muted-foreground">
          <span>Script</span>
          <span className="tabular-nums">
            {body.length} / {MAX_BODY_LENGTH}
          </span>
        </span>
        <textarea
          name="body"
          value={body}
          onChange={(e) => setBody(e.target.value)}
          rows={18}
          required
          maxLength={MAX_BODY_LENGTH}
          spellCheck={false}
          autoCapitalize="off"
          autoCorrect="off"
          placeholder={'set -eu\nsystemctl restart "$ZS_SERVICE"\nsystemctl --no-pager status "$ZS_SERVICE"'}
          className={TEXTAREA_CLASS}
        />
        <span className="block text-xs text-muted-foreground">
          Runs as root. Parameters arrive as environment variables
          (<code>ZS_NAME</code>), never as script text, so quote them like any
          other variable: <code>&quot;$ZS_NAME&quot;</code>.
        </span>
      </label>

      <div className="space-y-2">
        <div className="flex items-center justify-between">
          <span className="text-sm font-medium">Parameters</span>
          <Button type="button" size="sm" variant="outline" onClick={addParam}>
            <PlusIcon />
            Add parameter
          </Button>
        </div>
        {params.length === 0 && (
          <p className="text-xs text-muted-foreground">
            No parameters. Add one for every value an operator should fill in
            at run time.
          </p>
        )}
        {params.map((p) => {
          const nameOk = PARAM_NAME_PATTERN.test(p.name.trim());
          return (
            <div key={p.key} className="space-y-2 rounded-lg border p-3">
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  value={p.name}
                  onChange={(e) => update(p.key, { name: e.target.value })}
                  placeholder="name"
                  aria-label="Parameter name"
                  aria-invalid={p.name !== "" && !nameOk}
                  className="w-40 font-mono"
                />
                <Select
                  value={p.type}
                  items={TYPE_LABELS}
                  onValueChange={(v) => v && update(p.key, { type: v as ParamType, default: "" })}
                >
                  <SelectTrigger className="w-32" size="sm">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {PARAM_TYPES.map((t) => (
                      <SelectItem key={t} value={t}>
                        {TYPE_LABELS[t]}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <label className="flex items-center gap-1.5 text-sm">
                  <Checkbox
                    checked={p.required}
                    onCheckedChange={(checked) => update(p.key, { required: checked === true })}
                  />
                  Required
                </label>
                <code className="text-xs text-muted-foreground">
                  {nameOk ? `$${envNameFor(p.name.trim())}` : "letters, digits, _"}
                </code>
                <Button
                  type="button"
                  size="icon-sm"
                  variant="ghost"
                  className="ml-auto"
                  aria-label={`Remove parameter ${p.name}`}
                  onClick={() => setParams((prev) => prev.filter((x) => x.key !== p.key))}
                >
                  <TrashIcon />
                </Button>
              </div>

              <div className="flex flex-wrap gap-2">
                <Input
                  value={p.description}
                  onChange={(e) => update(p.key, { description: e.target.value })}
                  placeholder="Description (shown in the run dialog)"
                  maxLength={200}
                  className="min-w-48 flex-1"
                />
                {p.type === "boolean" ? (
                  <Select
                    value={p.default || NO_DEFAULT}
                    items={BOOLEAN_DEFAULTS}
                    onValueChange={(v) =>
                      update(p.key, { default: !v || v === NO_DEFAULT ? "" : v })
                    }
                  >
                    <SelectTrigger className="w-36" size="sm">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value={NO_DEFAULT}>No default</SelectItem>
                      <SelectItem value="true">true</SelectItem>
                      <SelectItem value="false">false</SelectItem>
                    </SelectContent>
                  </Select>
                ) : (
                  <Input
                    value={p.default}
                    onChange={(e) => update(p.key, { default: e.target.value })}
                    placeholder="Default"
                    inputMode={p.type === "number" ? "decimal" : undefined}
                    className="w-40"
                  />
                )}
              </div>

              {p.type === "string" && (
                <div className="flex flex-wrap gap-2">
                  <Input
                    value={p.pattern}
                    onChange={(e) => update(p.key, { pattern: e.target.value })}
                    placeholder="Validation regex, e.g. [a-z0-9.-]+ (whole value)"
                    className="min-w-48 flex-1 font-mono"
                  />
                  <Input
                    value={p.maxLength}
                    onChange={(e) => update(p.key, { maxLength: e.target.value })}
                    placeholder="Max length (1024)"
                    inputMode="numeric"
                    className="w-40"
                  />
                </div>
              )}
              {p.type === "enum" && (
                <Input
                  value={p.options}
                  onChange={(e) => update(p.key, { options: e.target.value })}
                  placeholder="Options, comma separated: staging, production"
                />
              )}
            </div>
          );
        })}
      </div>

      {state.error && <p className="text-sm text-destructive">{state.error}</p>}
      {editing && state.ok && (
        <p className="text-sm text-muted-foreground">
          {state.changed ? `Saved as v${state.version}.` : "Nothing changed."}
        </p>
      )}
      <div className="flex items-center gap-3">
        <SaveButton label={editing ? "Save new version" : "Create script"} />
        {editing && (
          <span className="text-xs text-muted-foreground">
            Changing the script or its parameters adds a version; earlier
            versions stay available and runs record the version they used.
          </span>
        )}
      </div>
    </form>
  );
}
