import { z } from "zod";

/**
 * SSH key and local account management: value validation, operation schemas
 * and the shell scripts that carry a change to a device.
 *
 * Pure and dependency-free apart from zod, so the server, the forms and the
 * tests (host-access.test.mjs, which runs the scripts in a real shell against
 * temporary directories) share one implementation.
 *
 * Safety model, as for firewall changes: every value is validated against a
 * narrow pattern, then still single-quoted where it appears in the script.
 * Values read back from a device's inventory (a key to remove, a home
 * directory, a keys file path) are untrusted and go through the same schemas.
 *
 * Editing a file a user controls as root is the classic way to hand that user
 * root (they swap the file for a symlink to /etc/shadow between the check and
 * the write). So the script works out who controls the directory: every
 * component of the path as given and of its canonical form must be owned by
 * root, or by one other account, and no directory may be writable by group or
 * others (unless sticky); a symlink counts for its owner. When root controls
 * all of it, root edits the file; when the target user controls part of it,
 * the edit runs as that user (setpriv, runuser or su), so a race can only
 * reach what the user could reach anyway; anyone else controlling it is
 * refused. The edit itself is a constant snippet that receives its values in
 * the environment, refuses symlinks and non-regular files, writes a temporary
 * file in the same directory, checks the result line by line, keeps the
 * original mode and owner, and renames it into place.
 */

// ── Paths ────────────────────────────────────────────────────────────────────

export interface HostAccessPaths {
  /** Where accounts are looked up; tests point it at a fixture. */
  passwd: string;
}

export const DEFAULT_PATHS: HostAccessPaths = { passwd: "/etc/passwd" };

/** Must match the command limit in dispatchCommandSchema. */
export const MAX_SCRIPT_LENGTH = 8192;

export function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

// ── Values ───────────────────────────────────────────────────────────────────

/** Key types sshd accepts in authorized_keys (what the agent reports). */
export const KEY_TYPES = [
  "ssh-ed25519",
  "ecdsa-sha2-nistp256",
  "ecdsa-sha2-nistp384",
  "ecdsa-sha2-nistp521",
  "sk-ssh-ed25519@openssh.com",
  "sk-ecdsa-sha2-nistp256@openssh.com",
  "ssh-rsa",
  "ssh-dss",
  "ssh-rsa-cert-v01@openssh.com",
  "ssh-dss-cert-v01@openssh.com",
  "ssh-ed25519-cert-v01@openssh.com",
  "ecdsa-sha2-nistp256-cert-v01@openssh.com",
  "ecdsa-sha2-nistp384-cert-v01@openssh.com",
  "ecdsa-sha2-nistp521-cert-v01@openssh.com",
  "sk-ssh-ed25519-cert-v01@openssh.com",
  "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
] as const;
export type KeyType = (typeof KEY_TYPES)[number];

/** Types that may be added: plain public keys, no DSA, no certificates. */
export const ADDABLE_KEY_TYPES = [
  "ssh-ed25519",
  "ecdsa-sha2-nistp256",
  "ecdsa-sha2-nistp384",
  "ecdsa-sha2-nistp521",
  "sk-ssh-ed25519@openssh.com",
  "sk-ecdsa-sha2-nistp256@openssh.com",
  "ssh-rsa",
] as const;

/** Large enough for an 8192-bit RSA key; keeps scripts under the limit. */
export const MAX_BLOB_CHARS = 1500;

const USERNAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,31}$/;
export const usernameSchema = z
  .string()
  .regex(USERNAME, "Enter a user name: letters, digits, _ . - (not starting with - or a digit), at most 32");

/**
 * An absolute path of plain characters, without "." or ".." components or
 * doubled slashes. Keys files and home directories come from the device, so
 * they must pass this before they reach a script.
 */
const PATH_CHARS = /^\/[A-Za-z0-9._@+\/-]{0,254}$/;
export function isSafePath(p: string): boolean {
  if (!PATH_CHARS.test(p) || p.length < 2 || p.endsWith("/") || p.includes("//")) return false;
  return p
    .slice(1)
    .split("/")
    .every((c) => c !== "." && c !== ".." && c !== "");
}
export const pathSchema = z.string().refine(isSafePath, "Not a plain absolute path");
/** A home directory: a safe path, or "/". */
export const homeSchema = z.string().refine((p) => p === "/" || isSafePath(p), "Unsupported home directory");

/** Strict standard base64 to bytes, or null. */
export function base64Bytes(b64: string): Uint8Array | null {
  if (b64.length === 0 || b64.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) return null;
  let bin: string;
  try {
    bin = atob(b64);
  } catch {
    return null;
  }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** The type name an SSH public key blob starts with, or null. */
export function blobKeyType(b64: string): string | null {
  const b = base64Bytes(b64);
  if (!b || b.length < 4) return null;
  const n = ((b[0]! << 24) | (b[1]! << 16) | (b[2]! << 8) | b[3]!) >>> 0;
  if (n === 0 || n > 64 || n > b.length - 4) return null;
  let s = "";
  for (let i = 4; i < 4 + n; i++) s += String.fromCharCode(b[i]!);
  return s;
}

export const blobSchema = z
  .string()
  .max(MAX_BLOB_CHARS, "This key is too large to manage from here")
  .refine((b) => blobKeyType(b) !== null, "Not a valid SSH public key");

/** A key comment: printable ASCII without quotes or backslashes. */
export const commentSchema = z
  .string()
  .trim()
  .max(100)
  .regex(/^[A-Za-z0-9 ._@+:=,/()#-]*$/, "The comment may contain letters, digits, spaces and . _ @ + : = , / ( ) # -");

/** A from= pattern: an address, CIDR or host name pattern, optionally negated. */
export const fromPatternSchema = z
  .string()
  .trim()
  .regex(/^!?[A-Za-z0-9.:*?/_-]{1,64}$/, "Enter an address, CIDR or host pattern such as 10.0.0.0/8 or *.example.com");

export const FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{43}$/;

// ── Public key text ──────────────────────────────────────────────────────────

export interface ParsedPublicKey {
  keyType: (typeof ADDABLE_KEY_TYPES)[number];
  blob: string;
  comment: string;
}

/**
 * Reads a pasted public key ("type base64 [comment]", as in id_ed25519.pub).
 * Options are refused here: the form offers its own.
 */
export function parsePublicKey(text: string): { ok: true; key: ParsedPublicKey } | { ok: false; error: string } {
  const line = text.trim();
  if (!line) return { ok: false, error: "Paste a public key" };
  if (/[\r\n]/.test(line)) return { ok: false, error: "Paste one key, on one line" };
  const fields = line.split(/[ \t]+/);
  const type = fields[0]!;
  if (!(ADDABLE_KEY_TYPES as readonly string[]).includes(type)) {
    if ((KEY_TYPES as readonly string[]).includes(type)) {
      return { ok: false, error: `${type} keys cannot be added from here` };
    }
    return {
      ok: false,
      error: "Paste the public key itself (it starts with ssh-ed25519, ecdsa-sha2-… or ssh-rsa), without options",
    };
  }
  const blob = fields[1] ?? "";
  const parsed = blobSchema.safeParse(blob);
  if (!parsed.success) return { ok: false, error: parsed.error.issues[0]?.message ?? "Not a valid SSH public key" };
  if (blobKeyType(blob) !== type) return { ok: false, error: `The key data is not a ${type} key` };
  const comment = fields.slice(2).join(" ");
  const c = commentSchema.safeParse(comment);
  if (!c.success) return { ok: false, error: c.error.issues[0]?.message ?? "Unsupported comment" };
  return { ok: true, key: { keyType: type as ParsedPublicKey["keyType"], blob, comment: c.data } };
}

// ── Options ──────────────────────────────────────────────────────────────────

export const keyOptionsSchema = z.object({
  /** Only from these sources (from="…"). */
  from: z.array(fromPatternSchema).max(10).default([]),
  /** restrict: no forwarding, no pty, no ~/.ssh/rc. */
  restrict: z.boolean().default(false),
  noPortForwarding: z.boolean().default(false),
  noAgentForwarding: z.boolean().default(false),
  noX11Forwarding: z.boolean().default(false),
  noPty: z.boolean().default(false),
});
export type KeyOptions = z.infer<typeof keyOptionsSchema>;

/** The options field, from validated values only. */
export function renderOptions(o: KeyOptions): string {
  const parts: string[] = [];
  if (o.restrict) parts.push("restrict");
  if (o.from.length) parts.push(`from="${o.from.join(",")}"`);
  if (o.noPortForwarding) parts.push("no-port-forwarding");
  if (o.noAgentForwarding) parts.push("no-agent-forwarding");
  if (o.noX11Forwarding) parts.push("no-X11-forwarding");
  if (o.noPty) parts.push("no-pty");
  return parts.join(",");
}

// ── Operations ───────────────────────────────────────────────────────────────

function sameType(v: { keyType: string; blob: string }, ctx: z.RefinementCtx) {
  if (blobKeyType(v.blob) !== v.keyType) {
    ctx.addIssue({ code: "custom", path: ["blob"], message: `The key data is not a ${v.keyType} key` });
  }
}

const keyAdd = z
  .object({
    op: z.literal("key_add"),
    user: usernameSchema,
    /** As last reported; the script refuses if it changed. */
    home: homeSchema,
    file: pathSchema,
    keyType: z.enum(ADDABLE_KEY_TYPES),
    blob: blobSchema,
    comment: commentSchema.default(""),
    options: keyOptionsSchema.default({
      from: [],
      restrict: false,
      noPortForwarding: false,
      noAgentForwarding: false,
      noX11Forwarding: false,
      noPty: false,
    }),
  })
  .superRefine(sameType);

const removeTarget = z.object({
  user: usernameSchema,
  home: homeSchema,
  files: z.array(pathSchema).min(1).max(8),
});

const keyRemove = z
  .object({
    op: z.literal("key_remove"),
    keyType: z.enum(KEY_TYPES),
    blob: blobSchema,
    targets: z.array(removeTarget).min(1).max(20),
  })
  .superRefine(sameType);

const userLock = z.object({
  op: z.literal("user_lock"),
  user: usernameSchema,
  lock: z.boolean(),
});

export const hostAccessOpSchema = z.discriminatedUnion("op", [keyAdd, keyRemove, userLock]);
export type HostAccessOp = z.infer<typeof hostAccessOpSchema>;

/** The file sshd reads by default: the first AuthorizedKeysFile entry. */
export function defaultKeysFile(
  user: string,
  home: string,
  uid: number,
  patterns: readonly string[] | undefined,
): string | null {
  for (const p of patterns?.length ? patterns : [".ssh/authorized_keys"]) {
    const path = expandKeysFile(p, user, home, uid);
    if (path && isSafePath(path)) return path;
  }
  return null;
}

/** %h, %u, %U and %% as sshd expands them; relative means under home. */
export function expandKeysFile(pattern: string, user: string, home: string, uid: number): string | null {
  if (!pattern || pattern.toLowerCase() === "none") return null;
  let out = "";
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i];
    if (c !== "%") {
      out += c;
      continue;
    }
    const t = pattern[++i];
    if (t === "%") out += "%";
    else if (t === "h") out += home;
    else if (t === "u") out += user;
    else if (t === "U") out += String(uid);
    else return null;
  }
  if (!out.startsWith("/")) {
    if (!home.startsWith("/")) return null;
    out = `${home.replace(/\/+$/, "")}/${out}`;
  }
  return out;
}

// ── Descriptions ─────────────────────────────────────────────────────────────

function shortFp(fp: string | undefined): string {
  return fp && FINGERPRINT.test(fp) ? ` ${fp.slice(0, 19)}…` : "";
}

export function describeOp(op: HostAccessOp, fingerprint?: string): string {
  switch (op.op) {
    case "key_add":
      return `add ${op.keyType} key${op.comment ? ` "${op.comment}"` : ""}${shortFp(fingerprint)} to ${op.user}`;
    case "key_remove": {
      const users = [...new Set(op.targets.map((t) => t.user))];
      return `remove ${op.keyType} key${shortFp(fingerprint)} from ${users.join(", ")}`;
    }
    case "user_lock":
      return `${op.lock ? "lock" : "unlock"} account ${op.user}`;
  }
}

// ── Script ───────────────────────────────────────────────────────────────────

/**
 * Matches key lines the way sshd parses them: a key at the start of the line,
 * or after an options field that ends at the first space or tab outside
 * double quotes (\" does not end a quoted string). With count=1 it prints how
 * many lines hold the key; otherwise it copies the file, dropping those lines
 * (remove) or appending ZS_LINE when there are none (add). Values come from
 * ENVIRON, which awk does not escape-process.
 */
const AWK = `function m(l, i, c, q, n, a) {
sub(/\\r$/, "", l); sub(/^[ \\t]+/, "", l)
if (l == "" || l ~ /^#/) return 0
n = split(l, a, /[ \\t]+/)
if (a[1] == T && a[2] == B) return 1
n = length(l)
for (i = 1; i <= n; i++) { c = substr(l, i, 1); if (!q && (c == " " || c == "\\t")) break
if (c == "\\\\" && substr(l, i + 1, 1) == "\\"") i++; else if (c == "\\"") q = !q }
l = substr(l, i); sub(/^[ \\t]+/, "", l); split(l, a, /[ \\t]+/)
return a[1] == T && a[2] == B }
BEGIN { T = ENVIRON["ZS_TYPE"]; B = ENVIRON["ZS_BLOB"]; A = ENVIRON["ZS_ACTION"] }
{ if (m($0)) { k++; if (A == "remove") next } if (!count) print }
END { if (count) print k + 0, NR; else if (A == "add" && !k) print ENVIRON["ZS_LINE"] }`;

/**
 * The edit, run as root or as the target user. Constant: every value it
 * needs arrives in the environment. Exit 0 changed, 10 nothing to do.
 * Checks the result before the rename: the key gone (or present once) and
 * every other line kept.
 */
const EDIT = `set -eu
umask 077
f=$ZS_FILE d=$ZS_DIR a=$ZS_ACTION src=/dev/null
no() { echo "$*" >&2; exit 3; }
if [ "$ZS_MKDIR" = 1 ] && [ ! -e "$d" ] && [ ! -L "$d" ]; then mkdir -m "$ZS_DIRMODE" "$d"; fi
[ ! -L "$d" ] && [ -d "$d" ] || no "$d is a symlink or not a directory; refusing"
[ ! -L "$f" ] || no "$f is a symlink; refusing"
if [ -e "$f" ]; then
  [ -f "$f" ] || no "$f is not a regular file; refusing"
  [ $(($(wc -c < "$f"))) -le 1048576 ] || no "$f is larger than 1 MiB; refusing"
  own=$(stat -c %u:%g "$f") mode=$(stat -c %a "$f")
  [ "$(id -u)" = 0 ] || [ "\${own%:*}" = "$(id -u)" ] || no "$f is owned by uid \${own%:*}; refusing"
  src=$f
fi
set -- $(awk -v count=1 "$ZS_AWK" "$src")
n=$1
if [ $a = remove ] && [ $n = 0 ]; then echo "$f: key not present"; exit 10; fi
if [ $a = add ] && [ $n != 0 ]; then echo "$f: key already present"; exit 10; fi
t=$(mktemp "$d/.zenstier-keys.XXXXXX")
trap 'rm -f "$t"' EXIT
awk "$ZS_AWK" "$src" > "$t"
if [ $a = remove ]; then w="0 $(($2 - n))"; else w="1 $(($2 + 1))"; fi
[ "$(awk -v count=1 "$ZS_AWK" "$t")" = "$w" ] || no "$f: the edited file did not check out; left unchanged"
if [ "$src" = "$f" ]; then
  chmod "$mode" "$t"
  if [ "$(id -u)" = 0 ]; then chown "$own" "$t"; fi
else
  chmod "$ZS_NEWMODE" "$t"
fi
mv -f "$t" "$f"
trap - EXIT
if [ $a = remove ]; then echo "$f: removed $n line(s)"; else echo "$f: key added"; fi`;

/** Account lookup, path control check and identity switch. */
const FUNCTIONS = `fail() { echo "zenstier: $*" >&2; exit 3; }
note() {
  [ "$1" = 0 ] && return 0
  if [ "$CTL" = 0 ]; then CTL=$1; elif [ "$CTL" != "$1" ]; then fail "$2 belongs to uid $1, another account; refusing"; fi
}
check_dir() {
  st=$(stat -c '%u %a' "$1") || fail "cannot read $1"
  m=$((0\${st#* }))
  [ $((m & 18)) = 0 ] || [ $((m & 512)) != 0 ] || fail "$1 is writable by group or others; refusing"
  note "\${st% *}" "$1"
}
walk() {
  p= r=\${1#/}
  check_dir /
  while [ -n "$r" ]; do
    case $r in */*) c=\${r%%/*} r=\${r#*/} ;; *) c=$r r= ;; esac
    [ -n "$c" ] || continue
    p=$p/$c
    if [ -L "$p" ]; then note "$(stat -c %u "$p")" "$p"; else check_dir "$p"; fi
  done
}
run_as() {
  if [ "$(id -u)" = "$1" ]; then sh -c "$EDIT"
  elif [ "$(id -u)" != 0 ]; then fail "not root, cannot act as $2"
  elif command -v setpriv >/dev/null; then setpriv --reuid="$1" --regid="$U_GID" --clear-groups sh -c "$EDIT"
  elif command -v runuser >/dev/null; then runuser -u "$2" -- sh -c "$EDIT"
  else su -s /bin/sh -c "$EDIT" "$2"; fi
}
edit_file() {
  e=$(awk -F: -v u="$1" '$1 == u { print $3 ":" $4 ":" $6; exit }' "$PASSWD")
  [ -n "$e" ] || fail "user $1 does not exist"
  U_UID=\${e%%:*} e=\${e#*:} U_GID=\${e%%:*} U_HOME=\${e#*:}
  [ "$U_HOME" = "$2" ] || fail "the home directory of $1 is now $U_HOME, not $2; refresh the inventory"
  dir=\${3%/*} ZS_MKDIR=0
  parent=\${dir:-/}
  if [ ! -d "$parent" ]; then
    [ $ZS_ACTION = add ] && [ "$dir" = "\${U_HOME%/}/.ssh" ] || fail "$dir does not exist"
    ZS_MKDIR=1 parent=$U_HOME
  fi
  CTL=0
  walk "$parent"
  R=$(cd "$parent" && pwd -P) || fail "cannot resolve $parent"
  walk "$R"
  [ "$CTL" = 0 ] || [ "$CTL" = "$U_UID" ] || fail "$parent is controlled by uid $CTL, not by $1; refusing"
  ZS_DIR=$R
  [ $ZS_MKDIR = 0 ] || ZS_DIR=\${R%/}/.ssh
  ZS_FILE=\${ZS_DIR%/}/\${3##*/}
  # sshd reads the file as the user, so a root-owned one must be readable.
  if [ "$CTL" = 0 ] && [ "$U_UID" != 0 ]; then ZS_NEWMODE=644 ZS_DIRMODE=755; else ZS_NEWMODE=600 ZS_DIRMODE=700; fi
  export ZS_FILE ZS_DIR ZS_MKDIR ZS_NEWMODE ZS_DIRMODE
  run_as "$CTL" "$1"
}
changed=0 nothing=0 failed=0
target() {
  set +e
  (set -e; edit_file "$@")
  rc=$?
  set -e
  case $rc in 0) changed=$((changed + 1)) ;; 10) nothing=$((nothing + 1)) ;; *) failed=$((failed + 1)) ;; esac
}`;

export interface ScriptContext {
  paths?: HostAccessPaths;
  /** For the description only. */
  fingerprint?: string;
}

export interface BuiltScript {
  script: string;
  description: string;
}

const HEADER = "# Zenstier host access: ";

/** Builds the script for one validated operation. Throws when it would be too long. */
export function buildHostAccessScript(op: HostAccessOp, ctx: ScriptContext = {}): BuiltScript {
  const paths = ctx.paths ?? DEFAULT_PATHS;
  const description = describeOp(op, ctx.fingerprint);
  const q = shellQuote;
  const lines = [
    HEADER + description.replace(/[^\x20-\x7e]/g, "?"),
    "set -eu",
    "export LC_ALL=C",
    `PASSWD=${q(paths.passwd)}`,
  ];

  switch (op.op) {
    case "key_add":
    case "key_remove": {
      lines.push(
        `ZS_TYPE=${q(op.keyType)}`,
        `ZS_BLOB=${q(op.blob)}`,
        `ZS_ACTION=${op.op === "key_add" ? "add" : "remove"}`,
      );
      if (op.op === "key_add") {
        // Assembled here rather than repeating the blob, which can be most
        // of the script's length budget.
        lines.push(
          `ZS_OPTS=${q(renderOptions(op.options))}`,
          `ZS_COMMENT=${q(op.comment)}`,
          `ZS_LINE="$ZS_TYPE $ZS_BLOB"`,
          `[ -z "$ZS_OPTS" ] || ZS_LINE="$ZS_OPTS $ZS_LINE"`,
          `[ -z "$ZS_COMMENT" ] || ZS_LINE="$ZS_LINE $ZS_COMMENT"`,
        );
      }
      lines.push(
        `ZS_AWK=${q(AWK)}`,
        `export ZS_TYPE ZS_BLOB ZS_ACTION ZS_AWK${op.op === "key_add" ? " ZS_LINE" : ""}`,
        `EDIT=${q(EDIT)}`,
        FUNCTIONS,
      );
      if (op.op === "key_add") {
        lines.push(`target ${q(op.user)} ${q(op.home)} ${q(op.file)}`);
        lines.push(
          `if [ "$failed" -ne 0 ]; then exit 1; fi`,
          `if [ "$changed" -eq 0 ]; then echo "The key was already there; nothing changed."; fi`,
        );
      } else {
        for (const t of op.targets) {
          for (const f of t.files) lines.push(`target ${q(t.user)} ${q(t.home)} ${q(f)}`);
        }
        lines.push(
          `echo "Removed from $changed file(s); $nothing without the key; $failed failed."`,
          `if [ "$failed" -ne 0 ]; then exit 1; fi`,
          `if [ "$changed" -eq 0 ]; then echo "The key was not found: it may already be gone." >&2; exit 4; fi`,
        );
      }
      break;
    }
    case "user_lock": {
      lines.push(
        `user=${q(op.user)}`,
        `uid=$(awk -F: -v u="$user" '$1 == u { print $3; exit }' "$PASSWD")`,
        `[ -n "$uid" ] || { echo "User $user does not exist." >&2; exit 3; }`,
        `[ "$uid" != 0 ] || { echo "Refusing to ${op.lock ? "lock" : "unlock"} an account with uid 0." >&2; exit 3; }`,
      );
      if (op.lock) {
        lines.push(`if command -v usermod >/dev/null 2>&1; then
  usermod -L -e 1 "$user"
  echo "Locked $user: password disabled and account expired, so key logins are refused too."
elif command -v passwd >/dev/null 2>&1; then
  passwd -l "$user"
  echo "Locked the password of $user. usermod is not installed, so SSH key logins still work." >&2
else
  echo "Neither usermod nor passwd is installed." >&2; exit 3
fi`);
      } else {
        lines.push(`if command -v usermod >/dev/null 2>&1; then
  usermod -e '' "$user"
  if usermod -U "$user" 2>/dev/null; then echo "Unlocked $user."; else echo "Cleared the expiry of $user; the password stays unusable (none was set), key logins work again."; fi
elif command -v passwd >/dev/null 2>&1; then
  passwd -u "$user"
else
  echo "Neither usermod nor passwd is installed." >&2; exit 3
fi`);
      }
      break;
    }
  }

  const script = lines.join("\n");
  if (script.length > MAX_SCRIPT_LENGTH) throw new Error("The generated script is too long");
  return { script, description };
}

/**
 * Builds a removal, splitting its targets over several scripts when one
 * would be too long (many users carrying the key on one host).
 */
export function buildHostAccessScripts(op: HostAccessOp, ctx: ScriptContext = {}): BuiltScript[] {
  try {
    return [buildHostAccessScript(op, ctx)];
  } catch (err) {
    if (op.op !== "key_remove") throw err;
    const files = op.targets.flatMap((t) => t.files.map((f) => ({ ...t, files: [f] })));
    if (files.length < 2) throw err;
    const half = Math.ceil(files.length / 2);
    return [
      ...buildHostAccessScripts({ ...op, targets: files.slice(0, half) }, ctx),
      ...buildHostAccessScripts({ ...op, targets: files.slice(half) }, ctx),
    ];
  }
}

/** Quick: no package downloads. */
export const HOST_ACCESS_TIMEOUT_MS = 2 * 60_000;
