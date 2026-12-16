/**
 * Connection events from the zenstier-ip-policy broker plugin
 * (infra/mosquitto/ip-policy), published on $SYS/broker/zenstier/connections.
 *
 * The address is the TCP peer the broker saw. It is the only address Zenstier
 * attributes to a device's broker connection: anything the agent says about
 * itself is ignored for this purpose.
 *
 * Pure and dependency-free so the unit test (broker-connection-event.test.mjs)
 * runs under plain node. Addresses come back as the broker wrote them;
 * callers canonicalise with normalizeIp from ./ip before comparing.
 */

export type ConnectionEventKind =
  /** Authenticated and connected. */
  | "connect"
  /** Refused before the password was checked: address outside the policy. */
  | "blocked"
  /** A live session dropped because a policy change no longer admits it. */
  | "kicked";

export interface ConnectionEvent {
  kind: ConnectionEventKind;
  username: string;
  clientId: string | null;
  /** As the broker wrote it (may be IPv4-mapped IPv6); null if it had none. */
  address: string | null;
  /** The broker listener the client connected to. */
  listenerPort: number | null;
  reason: string | null;
  /** Broker clock, epoch seconds. */
  at: Date;
}

const KINDS: ReadonlySet<string> = new Set(["connect", "blocked", "kicked"]);
const MAX_FIELD = 256;

function shortString(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 && value.length <= MAX_FIELD ? value : null;
}

/**
 * Parses one event payload. Returns null for anything malformed, including
 * a version this code does not know: an event is only ever acted on when
 * every field is understood.
 */
export function parseConnectionEvent(payload: string | Uint8Array, now: Date = new Date()): ConnectionEvent | null {
  let data: unknown;
  try {
    data = JSON.parse(typeof payload === "string" ? payload : new TextDecoder().decode(payload));
  } catch {
    return null;
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) return null;
  const o = data as Record<string, unknown>;
  if (o.v !== 1) return null;
  if (typeof o.event !== "string" || !KINDS.has(o.event)) return null;
  const username = shortString(o.username);
  if (!username) return null;

  const address = shortString(o.address);
  const port = o.listenerPort;
  const listenerPort = typeof port === "number" && Number.isInteger(port) && port > 0 && port < 65536 ? port : null;
  const ts = typeof o.ts === "number" && Number.isFinite(o.ts) && o.ts > 0 ? new Date(o.ts * 1000) : now;

  return {
    kind: o.event as ConnectionEventKind,
    username,
    clientId: shortString(o.clientid),
    address,
    listenerPort,
    reason: shortString(o.reason),
    // A broker clock far from ours is not worth trusting for ordering.
    at: Math.abs(ts.getTime() - now.getTime()) > 5 * 60_000 ? now : ts,
  };
}

/** One entry of the plugin's `listConnections` answer. */
export interface LiveConnection {
  username: string;
  clientId: string | null;
  address: string | null;
}

export function parseLiveConnections(data: unknown): LiveConnection[] {
  if (!data || typeof data !== "object") return [];
  const list = (data as { connections?: unknown }).connections;
  if (!Array.isArray(list)) return [];
  const out: LiveConnection[] = [];
  for (const entry of list) {
    if (!entry || typeof entry !== "object") continue;
    const e = entry as Record<string, unknown>;
    const username = shortString(e.username);
    if (!username) continue;
    out.push({ username, clientId: shortString(e.clientid), address: shortString(e.address) });
  }
  return out;
}

/** One entry of the plugin's `listPolicies` answer. */
export interface BrokerPolicy {
  username: string;
  cidrs: string[];
}

export function parseBrokerPolicies(data: unknown): BrokerPolicy[] | null {
  if (!data || typeof data !== "object") return null;
  const list = (data as { policies?: unknown }).policies;
  if (!Array.isArray(list)) return null;
  const out: BrokerPolicy[] = [];
  for (const entry of list) {
    if (!entry || typeof entry !== "object") continue;
    const e = entry as Record<string, unknown>;
    const username = shortString(e.username);
    if (!username || !Array.isArray(e.cidrs)) continue;
    out.push({ username, cidrs: e.cidrs.filter((c): c is string => typeof c === "string") });
  }
  return out;
}

/** True when two policies admit exactly the same ranges (order ignored). */
export function sameCidrs(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  const set = new Set(a);
  return b.every((c) => set.has(c));
}
