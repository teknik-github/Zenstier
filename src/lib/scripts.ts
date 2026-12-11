import { z } from "zod";

/**
 * Saved scripts (runbooks): parameter definitions, value validation and the
 * shell wrapper that carries a script to a device as an ordinary `exec`.
 *
 * Pure and dependency-free apart from zod, so the server, the run dialog and
 * the console share one implementation, and the quoting can be unit-tested on
 * its own (scripts.test.mjs).
 *
 * Safety model: parameter values never become script text. Each value is
 * exported as `ZS_<NAME>` using POSIX single quotes, and the body is passed as
 * one single-quoted argument to `sh -c` / `bash -c`. Inside single quotes the
 * shell interprets nothing, and the only character that needs escaping is the
 * quote itself (`'` becomes `'\''`). Names are restricted to identifiers, so
 * they are safe unquoted.
 */

/** Script names double as console arguments and URL segments. */
export const SCRIPT_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
export const PARAM_NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/;

/** Must match the command limit in dispatchCommandSchema. */
export const MAX_COMMAND_LENGTH = 8192;
export const MAX_BODY_LENGTH = 7000;
export const MAX_PARAMS = 20;
/** Applied to string parameters that do not set their own maxLength. */
export const DEFAULT_MAX_LENGTH = 1024;
export const MAX_VALUE_LENGTH = 4096;

export const INTERPRETERS = ["sh", "bash"] as const;
export type Interpreter = (typeof INTERPRETERS)[number];

export const PARAM_TYPES = ["string", "number", "boolean", "enum"] as const;
export type ParamType = (typeof PARAM_TYPES)[number];

const emptyToUndefined = (v: unknown) =>
  typeof v === "string" && v.trim() === "" ? undefined : v;

const optionalText = (max: number) =>
  z.preprocess(emptyToUndefined, z.string().trim().max(max).optional());

const paramBase = {
  name: z
    .string()
    .max(48, "Parameter names are at most 48 characters")
    .regex(
      PARAM_NAME_PATTERN,
      "Parameter names must start with a letter or underscore and contain only letters, digits and underscores",
    ),
  description: optionalText(200),
  required: z.boolean().default(false),
};

const paramDefinitionSchema = z.discriminatedUnion("type", [
  z.object({
    ...paramBase,
    type: z.literal("string"),
    default: z.preprocess(emptyToUndefined, z.string().max(MAX_VALUE_LENGTH).optional()),
    pattern: optionalText(200),
    maxLength: z.number().int().min(1).max(MAX_VALUE_LENGTH).optional(),
  }),
  z.object({
    ...paramBase,
    type: z.literal("number"),
    default: z.number().finite().optional(),
  }),
  z.object({
    ...paramBase,
    type: z.literal("boolean"),
    default: z.boolean().optional(),
  }),
  z.object({
    ...paramBase,
    type: z.literal("enum"),
    options: z
      .array(z.string().trim().min(1).max(200))
      .min(1, "An enum needs at least one option")
      .max(50),
    default: z.preprocess(emptyToUndefined, z.string().optional()),
  }),
]);

export type ScriptParam = z.infer<typeof paramDefinitionSchema>;

/** Parameter definitions, checked for internal consistency. */
export const scriptParamsSchema = z
  .array(paramDefinitionSchema)
  .max(MAX_PARAMS, `At most ${MAX_PARAMS} parameters`)
  .superRefine((params, ctx) => {
    const seen = new Set<string>();
    params.forEach((param, i) => {
      // Env names are upper-cased, so `port` and `PORT` would collide.
      const env = envNameFor(param.name);
      if (seen.has(env)) {
        ctx.addIssue({
          code: "custom",
          path: [i, "name"],
          message: `Duplicate parameter ${param.name} (names are case-insensitive)`,
        });
      }
      seen.add(env);

      if (param.type === "string" && param.pattern) {
        try {
          new RegExp(param.pattern);
        } catch {
          ctx.addIssue({
            code: "custom",
            path: [i, "pattern"],
            message: `${param.name}: the validation pattern is not a valid regular expression`,
          });
          return;
        }
      }
      if (param.type === "enum" && new Set(param.options).size !== param.options.length) {
        ctx.addIssue({
          code: "custom",
          path: [i, "options"],
          message: `${param.name}: options must be unique`,
        });
      }
      if (param.default !== undefined) {
        const check = presentValueSchema(param).safeParse(param.default);
        if (!check.success) {
          ctx.addIssue({
            code: "custom",
            path: [i, "default"],
            message: `${param.name}: default ${check.error.issues[0]?.message ?? "is invalid"}`,
          });
        }
      }
    });
  });

export function envNameFor(paramName: string): string {
  return `ZS_${paramName.toUpperCase()}`;
}

const NUMERIC = /^-?\d+(\.\d+)?$/;
const TRUE_WORDS = new Set(["true", "1", "yes", "on"]);
const FALSE_WORDS = new Set(["false", "0", "no", "off"]);

/**
 * Validates one supplied (non-empty) value and returns its string form.
 *
 * Values arrive as JSON from the API and as strings from forms and the
 * console, so numbers and booleans also accept their textual spellings.
 */
function presentValueSchema(param: ScriptParam): z.ZodType<string> {
  switch (param.type) {
    case "string": {
      const max = param.maxLength ?? DEFAULT_MAX_LENGTH;
      let schema = z
        .string()
        .max(max, `must be at most ${max} characters`)
        .refine((v) => !v.includes("\0"), "must not contain NUL bytes");
      if (param.pattern) {
        // Anchored, so the pattern describes the whole value.
        const re = new RegExp(`^(?:${param.pattern})$`);
        schema = schema.refine((v) => re.test(v), `must match /${param.pattern}/`);
      }
      return z.preprocess(
        (v) => (typeof v === "number" || typeof v === "boolean" ? String(v) : v),
        schema,
      );
    }
    case "number":
      return z
        .preprocess(
          (v) => (typeof v === "string" && NUMERIC.test(v.trim()) ? Number(v.trim()) : v),
          z.number({ error: "must be a number" }).finite(),
        )
        .transform((n) => String(n));
    case "boolean":
      return z
        .preprocess((v) => {
          if (typeof v !== "string") return v;
          const word = v.trim().toLowerCase();
          if (TRUE_WORDS.has(word)) return true;
          if (FALSE_WORDS.has(word)) return false;
          return v;
        }, z.boolean({ error: "must be true or false" }))
        .transform((b) => (b ? "true" : "false"));
    case "enum":
      return z.enum(param.options as [string, ...string[]], {
        error: `must be one of ${param.options.join(", ")}`,
      });
  }
}

/** The string a parameter's default exports as, if it has one. */
export function formatDefault(param: ScriptParam): string | undefined {
  if (param.default === undefined) return undefined;
  const r = presentValueSchema(param).safeParse(param.default);
  return r.success ? r.data : undefined;
}

/**
 * Builds the zod schema for a run's parameter values from the definitions.
 *
 * Unknown keys are rejected so a misspelt parameter fails loudly instead of
 * silently running with the default. Every defined parameter appears in the
 * output: a missing optional one becomes its default, or the empty string.
 */
export function buildParamValuesSchema(params: ScriptParam[]) {
  const shape: Record<string, z.ZodType<string>> = {};
  for (const param of params) {
    const present = presentValueSchema(param);
    const fallback = formatDefault(param);
    shape[param.name] = z.unknown().transform((raw, ctx) => {
      if (raw === undefined || raw === null || raw === "") {
        if (fallback !== undefined) return fallback;
        if (param.required) {
          ctx.addIssue({ code: "custom", message: `${param.name} is required` });
          return z.NEVER;
        }
        return "";
      }
      const r = present.safeParse(raw);
      if (!r.success) {
        ctx.addIssue({
          code: "custom",
          message: `${param.name} ${r.error.issues[0]?.message ?? "is invalid"}`,
        });
        return z.NEVER;
      }
      return r.data;
    }) as z.ZodType<string>;
  }
  // Absent keys are filled with null first: zod reports a missing key whose
  // schema is not optional before the transform could supply the default.
  return z.preprocess((raw) => {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return raw;
    const filled: Record<string, unknown> = { ...raw };
    for (const param of params) filled[param.name] ??= null;
    return filled;
  }, z.strictObject(shape));
}

export type ParamValues = Record<string, string>;

/** Parses run-time values, returning a single readable error on failure. */
export function validateParamValues(
  params: ScriptParam[],
  raw: Record<string, unknown>,
): { ok: true; values: ParamValues } | { ok: false; error: string } {
  const r = buildParamValuesSchema(params).safeParse(raw);
  if (r.success) {
    // Every defined parameter is present, unknown keys are rejected.
    return { ok: true, values: r.data as ParamValues };
  }
  const issue = r.error.issues[0];
  if (issue?.code === "unrecognized_keys") {
    return { ok: false, error: `Unknown parameter: ${issue.keys.join(", ")}` };
  }
  return { ok: false, error: issue?.message ?? "Invalid parameters" };
}

/** POSIX single-quoting: safe for any string without NUL bytes. */
export function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

/** Normalises a body as saved: browsers submit textareas with CRLF. */
export function normaliseBody(body: string): string {
  return body.replace(/\r\n?/g, "\n");
}

const HEADER_PREFIX = "# zenstier script: ";

export interface RenderInput {
  name: string;
  version: number;
  interpreter: Interpreter;
  body: string;
  params: ScriptParam[];
  /** Output of validateParamValues. */
  values: ParamValues;
}

/**
 * Wraps a script version and its validated values into one shell command:
 *
 *   # zenstier script: restart-nginx v3
 *   export ZS_PORT='8080'
 *   exec bash -c '<body>' 'restart-nginx'
 *
 * The header line is what makes the history row readable. `exec` hands the
 * process over to the interpreter, so the exit code, timeout and process
 * group kill behave as for any other command, and stdin stays the agent's
 * /dev/null rather than the script text (a heredoc would let the first
 * command that reads stdin swallow the rest of the script).
 */
export function renderScriptCommand(input: RenderInput): string {
  if (!SCRIPT_NAME_PATTERN.test(input.name)) {
    throw new Error("Invalid script name");
  }
  if (!Number.isInteger(input.version) || input.version < 1) {
    throw new Error("Invalid script version");
  }
  if (!INTERPRETERS.includes(input.interpreter)) {
    throw new Error("Invalid interpreter");
  }
  if (input.body.includes("\0")) throw new Error("Script body contains a NUL byte");

  const lines = [`${HEADER_PREFIX}${input.name} v${input.version}`];
  for (const param of input.params) {
    // Definitions come from the database; re-check before using a name
    // unquoted on the command line.
    if (!PARAM_NAME_PATTERN.test(param.name)) throw new Error("Invalid parameter name");
    const value = input.values[param.name] ?? "";
    if (value.includes("\0")) throw new Error("Parameter value contains a NUL byte");
    lines.push(`export ${envNameFor(param.name)}=${shellQuote(value)}`);
  }
  lines.push(
    `exec ${input.interpreter} -c ${shellQuote(input.body)} ${shellQuote(input.name)}`,
  );
  return lines.join("\n");
}

/**
 * Recognises a wrapped script in command history.
 *
 * Display only: the text is whatever was dispatched, so a hand-typed command
 * could imitate the header. The audit row's metadata is the authoritative
 * record of which script ran.
 */
export function parseScriptHeader(
  command: string,
): { name: string; version: number } | null {
  const m = /^# zenstier script: ([A-Za-z0-9][A-Za-z0-9._-]{0,63}) v(\d+)\n/.exec(command);
  return m ? { name: m[1]!, version: Number(m[2]) } : null;
}

/**
 * Splits a console line into words, honouring '…' and "…" quoting and
 * backslash escapes outside single quotes, so `msg="hello world"` is one word.
 */
export function tokenizeArgs(input: string): { ok: true; words: string[] } | { ok: false; error: string } {
  const words: string[] = [];
  let current = "";
  let inWord = false;
  let quote: "'" | '"' | null = null;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    if (quote === "'") {
      if (ch === "'") quote = null;
      else current += ch;
      continue;
    }
    if (quote === '"') {
      if (ch === '"') quote = null;
      else if (ch === "\\" && i + 1 < input.length) current += input[++i];
      else current += ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (inWord) {
        words.push(current);
        current = "";
        inWord = false;
      }
      continue;
    }
    inWord = true;
    if (ch === "'" || ch === '"') quote = ch;
    else if (ch === "\\" && i + 1 < input.length) current += input[++i];
    else current += ch;
  }
  if (quote) return { ok: false, error: "Unterminated quote" };
  if (inWord) words.push(current);
  return { ok: true, words };
}

/** Turns `key=value` words into a map; rejects anything else. */
export function parseKeyValues(
  words: string[],
): { ok: true; values: Record<string, string> } | { ok: false; error: string } {
  const values: Record<string, string> = {};
  for (const word of words) {
    const eq = word.indexOf("=");
    if (eq <= 0) return { ok: false, error: `Expected key=value, got "${word}"` };
    const key = word.slice(0, eq);
    if (!PARAM_NAME_PATTERN.test(key)) {
      return { ok: false, error: `Invalid parameter name "${key}"` };
    }
    if (key in values) return { ok: false, error: `${key} given twice` };
    values[key] = word.slice(eq + 1);
  }
  return { ok: true, values };
}

export type DiffLine = { kind: "same" | "add" | "del"; text: string };

/** Line diff (longest common subsequence). Bodies are small, so O(n·m) is fine. */
export function diffLines(before: string, after: string): DiffLine[] {
  const a = before.split("\n");
  const b = after.split("\n");
  const n = a.length;
  const m = b.length;
  const lcs: number[][] = Array.from({ length: n + 1 }, () => new Array<number>(m + 1).fill(0));
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      lcs[i]![j] = a[i] === b[j] ? lcs[i + 1]![j + 1]! + 1 : Math.max(lcs[i + 1]![j]!, lcs[i]![j + 1]!);
    }
  }
  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      out.push({ kind: "same", text: a[i]! });
      i++;
      j++;
    } else if (lcs[i + 1]![j]! >= lcs[i]![j + 1]!) {
      out.push({ kind: "del", text: a[i++]! });
    } else {
      out.push({ kind: "add", text: b[j++]! });
    }
  }
  while (i < n) out.push({ kind: "del", text: a[i++]! });
  while (j < m) out.push({ kind: "add", text: b[j++]! });
  return out;
}
