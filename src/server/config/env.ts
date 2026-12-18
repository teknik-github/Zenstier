import "server-only";
import { z } from "zod";
import { parseCidrList, parseTrustedProxies } from "@/lib/ip";

/**
 * Validated process environment.
 *
 * Parsed once at module load. Importing this module from a Client Component is
 * a build error thanks to `server-only`, so secrets can never leak into the
 * browser bundle.
 */
const envSchema = z.object({
  NODE_ENV: z
    .enum(["development", "test", "production"])
    .default("development"),

  DATABASE_URL: z.string().min(1, "DATABASE_URL is required"),

  AUTH_SECRET: z.string().min(16, "AUTH_SECRET must be at least 16 chars"),
  /**
   * The dashboard's public URL. With AUTH_TRUST_HOST on, Auth.js otherwise
   * builds its URLs from the request's Host header, which a client or a
   * misconfigured proxy controls; production therefore requires it (see the
   * check below). Development may leave it unset so localhost and a LAN
   * address both work.
   */
  AUTH_URL: z.string().url().optional(),
  AUTH_TRUST_HOST: z
    .enum(["true", "false"])
    .default("true")
    .transform((v) => v === "true"),

  MQTT_URL: z.string().min(1).default("mqtt://localhost:1883"),
  MQTT_BACKEND_USERNAME: z.string().min(1),
  MQTT_BACKEND_PASSWORD: z.string().min(1),
  MQTT_CA_FILE: z.string().optional(),

  MQTT_PROVISIONER_USERNAME: z.string().min(1),
  MQTT_PROVISIONER_PASSWORD: z.string().min(1),

  REDIS_URL: z.string().min(1).default("redis://localhost:6379"),

  AGENT_MQTT_HOST: z.string().min(1).default("localhost"),
  AGENT_MQTT_PORT: z.coerce.number().int().positive().default(8883),

  /**
   * TLS pinning for agents: SPKI pins (base64 SHA-256 of the DER
   * SubjectPublicKeyInfo, as printed by scripts/tls-pin.sh), comma-separated,
   * for the broker and for this dashboard's HTTPS endpoint. The pin of each
   * *_CERT_FILE is added to its list, so the certificate in use is always
   * included and the lists only need the next key. Delivered at enrollment
   * and pushed to agents on every connect; an agent only enforces a set once
   * a connection has presented a key in it. Unset: agents are not pinned
   * (and already-pinned agents keep their pins). See INSTALL.md.
   */
  AGENT_TLS_BROKER_PINS: z.string().default(""),
  AGENT_TLS_SERVER_PINS: z.string().default(""),
  AGENT_TLS_BROKER_CERT_FILE: z.string().optional(),
  AGENT_TLS_SERVER_CERT_FILE: z.string().optional(),

  /**
   * Command signing. Agents run nothing that this ed25519 key (PKCS#8 PEM,
   * mode 0600, kept out of .env) did not sign. The certificate, issued with
   * the offline release key by `pnpm agent:release cert`, is how agents learn
   * the key: sent at enrollment and pushed whenever an agent reports another
   * key id. Both or neither. Unset: commands go out unsigned, which only
   * agents that predate signing accept. See INSTALL.md "Command signing".
   */
  COMMAND_SIGNING_KEY_FILE: z.string().optional(),
  COMMAND_SIGNING_CERT_FILE: z.string().optional(),
  // Release public key the certificate is checked against (base64 raw ed25519).
  // Defaults to agent/keys/agent-release.pub.
  AGENT_RELEASE_PUBLIC_KEY_FILE: z.string().optional(),

  COMMAND_RATE_LIMIT_PER_MINUTE: z.coerce.number().int().positive().default(30),

  /**
   * AI console. Any OpenAI-compatible endpoint works — DeepSeek, OpenAI,
   * Ollama, vLLM — so the provider is a deployment choice, not a code change.
   * Leaving AI_API_KEY unset simply disables the feature. There is no default
   * endpoint: device output, logs and terminal recordings the assistant reads
   * go to AI_BASE_URL, so setting a key without naming where it goes is
   * refused at startup (see checkedEnvSchema).
   */
  AI_BASE_URL: z.preprocess(
    (v) => (typeof v === "string" && v.trim() === "" ? undefined : v),
    z.string().url("AI_BASE_URL must be a URL, e.g. https://api.openai.com").optional(),
  ),
  AI_API_KEY: z.string().optional(),
  AI_MODEL: z.string().min(1).default("deepseek-chat"),
  AI_MAX_OUTPUT_TOKENS: z.coerce.number().int().positive().default(1500),
  AI_RATE_LIMIT_PER_HOUR: z.coerce.number().int().positive().default(60),
  /**
   * Agent loop bounds. A turn is one user message: the model may call
   * read-only tools for up to AI_MAX_TOOL_ROUNDS rounds, within
   * AI_TURN_TIMEOUT_SEC and AI_TURN_TOKEN_BUDGET (prompt + completion,
   * summed over the rounds). "off" for AI_TOOLS skips function calling
   * for providers that reject it; tool errors also fall back on their own.
   */
  AI_TOOLS: z.enum(["auto", "off"]).default("auto"),
  AI_MAX_TOOL_ROUNDS: z.coerce.number().int().min(1).max(16).default(8),
  AI_TURN_TIMEOUT_SEC: z.coerce.number().int().min(10).max(600).default(120),
  AI_TURN_TOKEN_BUDGET: z.coerce.number().int().min(1000).default(200_000),
  /**
   * Models a team may choose in its settings, comma-separated. Empty: any
   * well-formed name (the provider still rejects ones it does not serve).
   */
  AI_ALLOWED_MODELS: z
    .string()
    .default("")
    .transform((v) => v.split(",").map((m) => m.trim()).filter(Boolean)),
  /**
   * Prices in your currency per million tokens, for the usage page's cost
   * estimate. 0 leaves the estimate out. Cached input defaults to the
   * input price when unset.
   */
  AI_PRICE_INPUT_PER_MTOK: z.coerce.number().min(0).default(0),
  AI_PRICE_CACHED_INPUT_PER_MTOK: z.preprocess(
    (v) => (v === "" ? undefined : v),
    z.coerce.number().min(0).optional(),
  ),
  AI_PRICE_OUTPUT_PER_MTOK: z.coerce.number().min(0).default(0),
  /**
   * Unattended AI runs (alert investigations, scheduled AI tasks): at most
   * AI_AUTOMATION_CONCURRENCY at once in the worker, and an alert
   * investigation at most once per device and once per rule per
   * AI_INVESTIGATION_COOLDOWN_MIN.
   */
  AI_AUTOMATION_CONCURRENCY: z.coerce.number().int().min(1).max(10).default(2),
  AI_INVESTIGATION_COOLDOWN_MIN: z.coerce.number().int().min(1).max(1440).default(30),

  /**
   * Public sign-up. Off by default: this tool executes root commands, so an
   * open registration form is a liability. Accounts are created with
   * `pnpm user:create`, or by accepting an invite.
   */
  ALLOW_PUBLIC_REGISTRATION: z
    .enum(["true", "false"])
    .default("false")
    .transform((v) => v === "true"),

  /**
   * A member who joined by invite cannot approve requests for this many
   * hours after joining (0 turns it off). An insider who invites an address
   * they control gets no instant second pair of eyes, and the join is in the
   * audit log for that long before it can matter. Server-wide on purpose: a
   * team admin, the person this guards against, cannot lower it.
   */
  APPROVAL_NEW_MEMBER_COOLDOWN_HOURS: z.coerce.number().int().min(0).max(720).default(24),

  /**
   * Metric retention. Raw samples arrive every 30s per device, so without
   * pruning the table grows without bound — roughly 92M rows a year at 100
   * devices. Raw data is rolled up hourly, then deleted.
   */
  METRICS_RAW_RETENTION_HOURS: z.coerce.number().int().positive().default(48),
  METRICS_HOURLY_RETENTION_DAYS: z.coerce.number().int().positive().default(90),

  /**
   * Allows webhook URLs that resolve to private or loopback addresses.
   *
   * Off by default: a webhook is set with `device:update`, and a team Owner is
   * not the server administrator, so an unguarded URL lets a team member make
   * the server probe its own network. Turn it on only if you deliberately post
   * to a Mattermost or Gotify on your own LAN.
   */
  ALLOW_PRIVATE_WEBHOOKS: z
    .enum(["true", "false"])
    .default("false")
    .transform((v) => v === "true"),

  /**
   * Telegram API base. Overridable because the official host is blocked in
   * several countries and operators there run a mirror or egress proxy.
   */
  TELEGRAM_API_BASE: z.string().min(1).default("https://api.telegram.org"),

  /**
   * Vulnerability scanning of device package inventories against OSV. Only
   * ecosystem, package name and version leave the server (from the worker),
   * never hostnames or team data. VULN_OSV_URL may point at a mirror.
   */
  VULN_SCAN_ENABLED: z
    .enum(["true", "false"])
    .default("true")
    .transform((v) => v === "true"),
  VULN_OSV_URL: z.string().url().default("https://api.osv.dev"),

  /**
   * Single sign-on through any OpenID Connect provider (Keycloak, Authentik,
   * Google, Entra ID, Okta…). Enabled when all three of issuer, client id and
   * secret are set. Register the redirect URI
   * `<dashboard>/api/auth/callback/oidc` with the provider.
   */
  OIDC_ISSUER: z.string().url().optional(),
  OIDC_CLIENT_ID: z.string().min(1).optional(),
  OIDC_CLIENT_SECRET: z.string().min(1).optional(),
  /** Button label on the sign-in page. */
  OIDC_NAME: z.string().min(1).max(40).default("Single sign-on"),
  /**
   * Create accounts for anyone the provider authenticates, even when public
   * sign-up is closed. Only for a provider whose users are all meant to have
   * access (your company directory), never a public one like Google.
   */
  OIDC_AUTO_PROVISION: z
    .enum(["true", "false"])
    .default("false")
    .transform((v) => v === "true"),
  /**
   * Treat the provider's email as verified even without an
   * `email_verified: true` claim. Some providers (Entra ID) never send the
   * claim. Linking an SSO login to an existing account by email depends on
   * this, so enable it only for a provider that controls its users' addresses.
   */
  OIDC_TRUST_EMAIL: z
    .enum(["true", "false"])
    .default("false")
    .transform((v) => v === "true"),

  /**
   * File transfers. Pushed files are staged here until the agent fetches
   * them, and pulled files are kept here for download. Relative paths resolve
   * against the working directory; the directory is created with 0700.
   */
  FILE_STORAGE_DIR: z.string().min(1).default("./data/transfers"),
  FILE_TRANSFER_MAX_MB: z.coerce.number().int().positive().max(4096).default(100),
  /** Stored copies are deleted this long after the transfer was requested. */
  FILE_TRANSFER_RETENTION_HOURS: z.coerce.number().int().positive().default(24),

  /**
   * Signed agent releases offered for remote update: zenstier-linux-<arch>
   * plus its .release.json from `pnpm agent:release sign`.
   */
  AGENT_RELEASES_DIR: z.string().min(1).default("./agent/dist"),

  /** Terminal sessions: closed after this long without a keystroke. */
  TERMINAL_IDLE_MINUTES: z.coerce.number().int().positive().max(24 * 60).default(15),
  /** Hard cap on a terminal session's length. */
  TERMINAL_MAX_HOURS: z.coerce.number().int().positive().max(72).default(4),
  /** Per-session transcript cap; output past it is shown but not stored. */
  TERMINAL_TRANSCRIPT_MAX_KB: z.coerce.number().int().nonnegative().default(2048),

  /**
   * Bearer token for the Prometheus endpoint, GET /api/v1/metrics. Unset, the
   * endpoint answers 404; an empty value counts as unset. Generate one with
   * `openssl rand -hex 32`.
   */
  METRICS_TOKEN: z.preprocess(
    (v) => (v === "" ? undefined : v),
    z.string().min(32, "METRICS_TOKEN must be at least 32 characters").optional(),
  ),

  /**
   * Reverse proxies in front of the dashboard, so the client address can be
   * read from X-Forwarded-For. Empty (the default) means none: the header is
   * then client-controlled, addresses are logged but never trusted, and IP
   * allowlists admit nobody. An integer N means N appending proxies; a list
   * of addresses/CIDRs names every proxy hop. See INSTALL.md.
   */
  TRUSTED_PROXIES: z
    .string()
    .default("")
    .superRefine((v, ctx) => {
      try {
        parseTrustedProxies(v);
      } catch (err) {
        ctx.addIssue({ code: "custom", message: (err as Error).message });
      }
    }),

  /**
   * Instance-wide IP blocklist (addresses/CIDRs, comma-separated), checked at
   * sign-in, API token use, enrollment and every team-scoped request.
   */
  BLOCKED_IPS: z
    .string()
    .default("")
    .transform((v, ctx) => {
      const { entries, errors } = parseCidrList(v, 1000);
      for (const message of errors) ctx.addIssue({ code: "custom", message });
      return entries;
    }),

  /**
   * Per-account sign-in lockout: this many failed attempts for one email
   * within the window lock it for LOGIN_LOCKOUT_MINUTES, from any address.
   */
  LOGIN_LOCKOUT_THRESHOLD: z.coerce.number().int().min(3).max(100).default(8),
  LOGIN_LOCKOUT_WINDOW_MINUTES: z.coerce.number().int().positive().max(24 * 60).default(15),
  LOGIN_LOCKOUT_MINUTES: z.coerce.number().int().positive().max(24 * 60).default(15),
  /**
   * Sign-in attempts per 15 minutes, summed over every request whose address
   * cannot be verified (no TRUSTED_PROXIES, or a request that bypassed the
   * proxy). Such an address is client-controlled, so the per-address limit
   * alone would not stop a password spray that varies X-Forwarded-For.
   * Successful sign-ins are refunded. 0 turns it off. Configure
   * TRUSTED_PROXIES and this never applies.
   */
  LOGIN_UNVERIFIED_LIMIT: z.coerce.number().int().min(0).max(100_000).default(300),

  /** Disables the MQTT worker; useful for `next build` and unit tests. */
  ZENSTIER_DISABLE_WORKER: z
    .union([z.literal("1"), z.literal("true")])
    .optional(),
});

/** Cross-field rules, kept apart so `Env` stays the plain object type. */
const checkedEnvSchema = envSchema.superRefine((v, ctx) => {
  // `next build` evaluates modules with NODE_ENV=production but serves
  // nothing; the deployment's .env may not exist on the build host.
  const building = process.env.NEXT_PHASE === "phase-production-build";
  if (v.AI_API_KEY && !v.AI_BASE_URL) {
    ctx.addIssue({
      code: "custom",
      path: ["AI_BASE_URL"],
      message:
        "AI_API_KEY is set but AI_BASE_URL is not. Name the provider explicitly (e.g. https://api.openai.com, " +
        "https://api.deepseek.com or http://localhost:11434 for Ollama): the assistant sends device output, " +
        "logs and terminal recordings there. Unset AI_API_KEY to turn the assistant off.",
    });
  }
  if (v.NODE_ENV === "production" && v.AUTH_TRUST_HOST && !v.AUTH_URL && !building) {
    ctx.addIssue({
      code: "custom",
      path: ["AUTH_URL"],
      message:
        "AUTH_URL is required in production while AUTH_TRUST_HOST is on: set it to the URL users open " +
        "(e.g. https://zenstier.example.com), or Auth.js builds its URLs from the client's Host header",
    });
  }
});

export type Env = z.infer<typeof envSchema>;

function loadEnv(): Env {
  const parsed = checkedEnvSchema.safeParse(process.env);
  if (!parsed.success) {
    const issues = parsed.error.issues
      .map((i) => `  - ${i.path.join(".") || "(root)"}: ${i.message}`)
      .join("\n");
    throw new Error(`Invalid environment configuration:\n${issues}`);
  }
  return parsed.data;
}

export const env: Env = loadEnv();

export const isProduction = env.NODE_ENV === "production";

/** The AI console is only offered when a provider is actually configured. */
export const isAiConfigured = Boolean(env.AI_API_KEY && env.AI_BASE_URL);

/**
 * Host (and port) of the AI endpoint, shown wherever team data is about to
 * be sent to it. Null when the assistant is off.
 */
export const aiEndpointHost: string | null = isAiConfigured ? new URL(env.AI_BASE_URL!).host : null;
export const isDevelopment = env.NODE_ENV === "development";

/** SSO is offered only when the provider is fully configured. */
export const isOidcConfigured = Boolean(
  env.OIDC_ISSUER && env.OIDC_CLIENT_ID && env.OIDC_CLIENT_SECRET,
);
