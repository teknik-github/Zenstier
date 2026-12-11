/**
 * IP address and CIDR parsing, matching, and client-address resolution from
 * X-Forwarded-For.
 *
 * Pure and dependency-free so the server, the proxy and the unit tests
 * (ip.test.mjs) share one implementation. Nothing here reads the environment
 * or the request: callers pass the header value and the parsed trusted-proxy
 * configuration in.
 *
 * Normalisation rules, applied everywhere:
 * - IPv4-mapped IPv6 (`::ffff:192.0.2.1`) is the IPv4 address. Node reports
 *   dual-stack sockets that way, so without this an allowlist entry
 *   `192.0.2.1` would never match.
 * - IPv6 zone ids (`fe80::1%eth0`) are dropped; they are local to the host.
 * - Canonical text is dotted decimal for IPv4 and RFC 5952 for IPv6
 *   (lowercase, longest zero run compressed).
 * - IPv4 octets with leading zeros are rejected rather than guessed at:
 *   `010.0.0.1` is octal to some parsers and decimal to others.
 */

export interface IpAddress {
  version: 4 | 6;
  /** 4 bytes for IPv4, 16 for IPv6. */
  bytes: number[];
}

export interface Cidr {
  version: 4 | 6;
  /** Network address, host bits cleared. */
  bytes: number[];
  prefix: number;
}

// ── Parsing ────────────────────────────────────────────────────────────────

function parseIpv4Bytes(text: string): number[] | null {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  const out: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith("0")) return null;
    const n = Number(part);
    if (n > 255) return null;
    out.push(n);
  }
  return out;
}

function parseIpv6Bytes(text: string): number[] | null {
  if (text.length === 0 || text.length > 45) return null;

  // A trailing dotted quad stands for the last two groups.
  let tail: number[] = [];
  let body = text;
  const lastColon = text.lastIndexOf(":");
  if (lastColon !== -1 && text.slice(lastColon + 1).includes(".")) {
    const v4 = parseIpv4Bytes(text.slice(lastColon + 1));
    if (!v4) return null;
    tail = [(v4[0]! << 8) | v4[1]!, (v4[2]! << 8) | v4[3]!];
    body = text.slice(0, lastColon + 1);
    // "::1.2.3.4" leaves "::", "a::1.2.3.4" leaves "a::"; a single trailing
    // colon ("a:1.2.3.4" → "a:") must become "a" so the split below works.
    if (body.endsWith(":") && !body.endsWith("::")) body = body.slice(0, -1);
  }

  const doubles = body.split("::").length - 1;
  if (doubles > 1) return null;

  const parseGroups = (s: string): number[] | null => {
    if (s === "") return [];
    const groups = s.split(":");
    const out: number[] = [];
    for (const g of groups) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };

  const wanted = 8 - tail.length;
  let groups: number[];
  if (doubles === 1) {
    const [left, right] = body.split("::") as [string, string];
    const l = parseGroups(left);
    const r = parseGroups(right);
    if (!l || !r) return null;
    const missing = wanted - l.length - r.length;
    // "::" must stand for at least one group.
    if (missing < 1) return null;
    groups = [...l, ...new Array<number>(missing).fill(0), ...r];
  } else {
    const g = parseGroups(body);
    if (!g || g.length !== wanted) return null;
    groups = g;
  }
  groups = [...groups, ...tail];
  if (groups.length !== 8) return null;

  const bytes: number[] = [];
  for (const g of groups) bytes.push(g >> 8, g & 0xff);
  return bytes;
}

function isV4Mapped(bytes: number[]): boolean {
  for (let i = 0; i < 10; i++) if (bytes[i] !== 0) return false;
  return bytes[10] === 0xff && bytes[11] === 0xff;
}

/**
 * Parses an IPv4 or IPv6 address. IPv4-mapped IPv6 comes back as IPv4.
 * Returns null for anything else, including ports and CIDR suffixes.
 */
export function parseIp(input: string): IpAddress | null {
  if (typeof input !== "string") return null;
  let text = input.trim();
  if (text.length === 0) return null;

  if (!text.includes(":")) {
    const v4 = parseIpv4Bytes(text);
    return v4 ? { version: 4, bytes: v4 } : null;
  }

  const zone = text.indexOf("%");
  if (zone !== -1) {
    // A zone id is only meaningful on a link-local address, but it is
    // harmless to drop anywhere; reject only an empty one.
    if (zone === text.length - 1) return null;
    text = text.slice(0, zone);
  }
  const v6 = parseIpv6Bytes(text);
  if (!v6) return null;
  if (isV4Mapped(v6)) return { version: 4, bytes: v6.slice(12) };
  return { version: 6, bytes: v6 };
}

/** Canonical text: dotted quad, or RFC 5952 compressed lowercase IPv6. */
export function formatIp(ip: IpAddress): string {
  if (ip.version === 4) return ip.bytes.join(".");

  const groups: number[] = [];
  for (let i = 0; i < 16; i += 2) groups.push((ip.bytes[i]! << 8) | ip.bytes[i + 1]!);

  // Longest run of two or more zero groups; the first one wins a tie.
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (groups[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    if (j - i > bestLen && j - i >= 2) {
      bestStart = i;
      bestLen = j - i;
    }
    i = j;
  }

  const hex = groups.map((g) => g.toString(16));
  if (bestStart === -1) return hex.join(":");
  const left = hex.slice(0, bestStart).join(":");
  const right = hex.slice(bestStart + bestLen).join(":");
  return `${left}::${right}`;
}

/** Normalises an address to its canonical text, or null if it is not one. */
export function normalizeIp(input: string): string | null {
  const ip = parseIp(input);
  return ip ? formatIp(ip) : null;
}

function maskBytes(bytes: number[], prefix: number): number[] {
  return bytes.map((b, i) => {
    const bitsHere = Math.max(0, Math.min(8, prefix - i * 8));
    const mask = bitsHere === 0 ? 0 : (0xff << (8 - bitsHere)) & 0xff;
    return b & mask;
  });
}

/**
 * Parses `addr` or `addr/prefix`. A bare address is a single host (/32 or
 * /128). Host bits are cleared, so `10.1.2.3/8` reads as `10.0.0.0/8`.
 * An IPv4-mapped IPv6 range of /96 or longer becomes the IPv4 range.
 */
export function parseCidr(input: string): Cidr | null {
  if (typeof input !== "string") return null;
  const text = input.trim();
  const slash = text.indexOf("/");
  const addrText = slash === -1 ? text : text.slice(0, slash);
  // Zone ids make no sense in a range.
  if (addrText.includes("%")) return null;

  let prefix: number | null = null;
  if (slash !== -1) {
    const p = text.slice(slash + 1);
    if (!/^\d{1,3}$/.test(p)) return null;
    if (p.length > 1 && p.startsWith("0")) return null;
    prefix = Number(p);
  }

  if (!addrText.includes(":")) {
    const v4 = parseIpv4Bytes(addrText);
    if (!v4) return null;
    const pfx = prefix ?? 32;
    if (pfx > 32) return null;
    return { version: 4, bytes: maskBytes(v4, pfx), prefix: pfx };
  }

  const v6 = parseIpv6Bytes(addrText);
  if (!v6) return null;
  const pfx = prefix ?? 128;
  if (pfx > 128) return null;
  if (isV4Mapped(v6) && pfx >= 96) {
    const p4 = pfx - 96;
    return { version: 4, bytes: maskBytes(v6.slice(12), p4), prefix: p4 };
  }
  return { version: 6, bytes: maskBytes(v6, pfx), prefix: pfx };
}

/** Canonical text: a bare address for a single host, `net/prefix` otherwise. */
export function formatCidr(cidr: Cidr): string {
  const addr = formatIp({ version: cidr.version, bytes: cidr.bytes });
  const host = cidr.version === 4 ? 32 : 128;
  return cidr.prefix === host ? addr : `${addr}/${cidr.prefix}`;
}

export function cidrContains(cidr: Cidr, ip: IpAddress): boolean {
  if (cidr.version !== ip.version) return false;
  const masked = maskBytes(ip.bytes, cidr.prefix);
  for (let i = 0; i < masked.length; i++) if (masked[i] !== cidr.bytes[i]) return false;
  return true;
}

/** True when `ip` (text) falls in any of the ranges (canonical text or parsed). */
export function ipMatchesAny(ip: string | IpAddress | null, ranges: readonly (string | Cidr)[]): boolean {
  if (ip === null) return false;
  const addr = typeof ip === "string" ? parseIp(ip) : ip;
  if (!addr) return false;
  for (const r of ranges) {
    const cidr = typeof r === "string" ? parseCidr(r) : r;
    if (cidr && cidrContains(cidr, addr)) return true;
  }
  return false;
}

export interface CidrListResult {
  /** Canonical, deduplicated, in input order. */
  entries: string[];
  /** One message per entry that did not parse. */
  errors: string[];
}

/**
 * Parses a user-entered list: one entry per line or comma-separated, `#`
 * starts a comment. Duplicates (after normalisation) are dropped.
 */
export function parseCidrList(input: string | readonly string[], maxEntries = 200): CidrListResult {
  const raw = (typeof input === "string" ? [input] : [...input]).flatMap((s) => s.split(/\r?\n/));
  const tokens: string[] = [];
  for (const line of raw) {
    const hash = line.indexOf("#");
    const content = hash === -1 ? line : line.slice(0, hash);
    for (const t of content.split(/[,\s]+/)) if (t.trim()) tokens.push(t.trim());
  }

  const entries: string[] = [];
  const errors: string[] = [];
  const seen = new Set<string>();
  for (const t of tokens) {
    const cidr = parseCidr(t);
    if (!cidr) {
      errors.push(`"${t.length > 60 ? `${t.slice(0, 60)}…` : t}" is not an IP address or CIDR range`);
      continue;
    }
    const canonical = formatCidr(cidr);
    if (seen.has(canonical)) continue;
    seen.add(canonical);
    entries.push(canonical);
  }
  if (entries.length > maxEntries) {
    errors.push(`At most ${maxEntries} entries are allowed`);
  }
  return { entries, errors };
}

// ── Trusted proxies and X-Forwarded-For ───────────────────────────────────

export type TrustedProxyConfig =
  | { mode: "none" }
  | { mode: "hops"; hops: number }
  | { mode: "cidrs"; cidrs: Cidr[] };

/**
 * Parses TRUSTED_PROXIES:
 * - empty or unset: no trusted proxy. Client addresses are unverified.
 * - an integer N ≥ 1: N reverse proxies, each appending to X-Forwarded-For.
 * - a list of addresses/CIDRs: every proxy hop that may append to the header.
 * Throws with a readable message on anything else.
 */
export function parseTrustedProxies(value: string | undefined | null): TrustedProxyConfig {
  const text = (value ?? "").trim();
  if (text === "" || text.toLowerCase() === "none") return { mode: "none" };
  if (/^\d+$/.test(text)) {
    const hops = Number(text);
    if (hops < 1 || hops > 10) throw new Error("TRUSTED_PROXIES hop count must be between 1 and 10");
    return { mode: "hops", hops };
  }
  const { entries, errors } = parseCidrList(text);
  if (errors.length) throw new Error(`TRUSTED_PROXIES: ${errors.join("; ")}`);
  return { mode: "cidrs", cidrs: entries.map((e) => parseCidr(e)!) };
}

/**
 * Reads one X-Forwarded-For element. Accepts what proxies actually write:
 * a bare address, `v4:port`, `[v6]` or `[v6]:port`, optionally quoted.
 * `unknown` and RFC 7239 obfuscated identifiers come back as null.
 */
export function parseForwardedElement(element: string): IpAddress | null {
  let t = element.trim();
  if (t.startsWith('"') && t.endsWith('"') && t.length >= 2) t = t.slice(1, -1).trim();
  if (t.startsWith("[")) {
    const close = t.indexOf("]");
    if (close === -1) return null;
    const rest = t.slice(close + 1);
    if (rest !== "" && !/^:\d{1,5}$/.test(rest)) return null;
    return parseIp(t.slice(1, close));
  }
  // Exactly one colon: an IPv4 address with a port.
  const colons = t.split(":").length - 1;
  if (colons === 1) {
    const [host, port] = t.split(":") as [string, string];
    if (!/^\d{1,5}$/.test(port)) return null;
    const ip = parseIp(host);
    return ip && ip.version === 4 ? ip : null;
  }
  return parseIp(t);
}

export interface ClientAddress {
  /** Canonical text, or null when no usable address was found. */
  ip: string | null;
  /**
   * True only when the address came from a configured trusted proxy. An
   * untrusted address is fine for logging and rate-limit buckets, and must
   * never grant access.
   */
  trusted: boolean;
}

/**
 * Picks the client address out of X-Forwarded-For.
 *
 * Next.js does not expose the socket peer to route handlers or Server
 * Actions. It fills X-Forwarded-For with the peer address only when the
 * request arrived WITHOUT that header, and passes a client-supplied header
 * through untouched. So the header always ends with whatever the nearest hop
 * wrote, and the peer itself (the nearest proxy) is never in it.
 *
 * - none: the right-most element is returned, untrusted. Without a proxy in
 *   front, a client can send any header it likes.
 * - hops N: the Nth element from the right, i.e. the one the outermost of N
 *   appending proxies saw as its peer. Fewer elements than N means the
 *   request skipped some proxies; the left-most is then the best there is.
 * - cidrs: walking from the right, skip elements inside the trusted ranges;
 *   the first one outside is the client. If every element is trusted the
 *   request came from a proxy host itself and the left-most is returned.
 *
 * An unparseable element where the client should be yields null.
 */
export function resolveClientAddress(
  forwardedFor: string | null | undefined,
  config: TrustedProxyConfig,
): ClientAddress {
  const elements = (forwardedFor ?? "")
    .split(",")
    .map((e) => e.trim())
    .filter((e) => e.length > 0);
  if (elements.length === 0) return { ip: null, trusted: false };

  const pick = (i: number, trusted: boolean): ClientAddress => {
    const ip = parseForwardedElement(elements[i]!);
    return ip ? { ip: formatIp(ip), trusted } : { ip: null, trusted: false };
  };

  switch (config.mode) {
    case "none":
      return pick(elements.length - 1, false);
    case "hops":
      return pick(Math.max(0, elements.length - config.hops), true);
    case "cidrs": {
      for (let i = elements.length - 1; i >= 0; i--) {
        const ip = parseForwardedElement(elements[i]!);
        if (!ip) return { ip: null, trusted: false };
        if (!ipMatchesAny(ip, config.cidrs)) return { ip: formatIp(ip), trusted: true };
      }
      return pick(0, true);
    }
  }
}

// ── Policy ─────────────────────────────────────────────────────────────────

export type IpDenyReason =
  /** The address is on a blocklist. */
  | "blocked"
  /** An allowlist is set and the address is not on it. */
  | "not_listed"
  /** An allowlist is set and the address cannot be verified. */
  | "unverified";

export type IpVerdict = { allowed: true } | { allowed: false; reason: IpDenyReason };

/**
 * One allow/deny decision. The blocklist is checked against the best-effort
 * address even when it is unverified: a spoofed header can only dodge a block,
 * never cause one for somebody else. An allowlist, on the other hand, admits
 * only a verified address, because admitting is what spoofing is for.
 */
export function evaluateIpAccess(
  address: ClientAddress,
  policy: { allowlist?: readonly string[]; blocklist?: readonly string[] },
): IpVerdict {
  if (policy.blocklist?.length && ipMatchesAny(address.ip, policy.blocklist)) {
    return { allowed: false, reason: "blocked" };
  }
  if (policy.allowlist?.length) {
    if (!address.trusted || !address.ip) return { allowed: false, reason: "unverified" };
    if (!ipMatchesAny(address.ip, policy.allowlist)) return { allowed: false, reason: "not_listed" };
  }
  return { allowed: true };
}
