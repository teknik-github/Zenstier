import "server-only";
import { lookup as dnsLookup } from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import { isIP, type LookupFunction } from "node:net";
import { Readable } from "node:stream";
import { env } from "@/server/config/env";

/**
 * Guards outbound requests to operator-supplied URLs.
 *
 * A webhook URL is attacker-controlled in the sense that matters: setting one
 * needs only `device:update`, and a team Owner is not the server
 * administrator. Someone invited to Zenstier who creates their own team can
 * reach that level, and would otherwise be able to make the server POST to its
 * own network — cloud metadata at 169.254.169.254, an internal admin API, a
 * database port. `sendTestNotification` returning the HTTP status turns that
 * from blind into a usable service scanner.
 *
 * The check runs at request time rather than only on save, because DNS can
 * change between the two. It is also bound to the connection: `safeFetch`
 * resolves once, vets every address, and then connects to exactly those
 * addresses through a pinned `lookup`, so a resolver that answers with a
 * public address for the check and 127.0.0.1 for the connection (DNS
 * rebinding) gains nothing. Redirects are not followed, so a 302 cannot land
 * somewhere the original host would not.
 */
export class BlockedUrlError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BlockedUrlError";
  }
}

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    value = value * 256 + n;
  }
  return value;
}

/** CIDR blocks that must never be reachable from a user-supplied URL. */
const BLOCKED_V4: [string, number, string][] = [
  ["0.0.0.0", 8, "this host"],
  ["10.0.0.0", 8, "private network"],
  ["100.64.0.0", 10, "carrier-grade NAT"],
  ["127.0.0.0", 8, "loopback"],
  ["169.254.0.0", 16, "link-local / cloud metadata"],
  ["172.16.0.0", 12, "private network"],
  ["192.0.0.0", 24, "IETF protocol assignments"],
  ["192.0.2.0", 24, "documentation"],
  ["192.88.99.0", 24, "6to4 relay anycast"],
  ["192.168.0.0", 16, "private network"],
  ["198.18.0.0", 15, "benchmarking"],
  ["198.51.100.0", 24, "documentation"],
  ["203.0.113.0", 24, "documentation"],
  ["224.0.0.0", 4, "multicast"],
  ["240.0.0.0", 4, "reserved"],
];

function describeBlockedV4Int(value: number): string | null {
  for (const [base, bits, label] of BLOCKED_V4) {
    const baseValue = ipv4ToInt(base)!;
    const mask = bits === 0 ? 0 : (-1 << (32 - bits)) >>> 0;
    if (((value & mask) >>> 0) === ((baseValue & mask) >>> 0)) return label;
  }
  return null;
}

function describeBlockedV4(ip: string): string | null {
  const value = ipv4ToInt(ip);
  if (value === null) return "malformed address";
  return describeBlockedV4Int(value);
}

/**
 * Parses an IPv6 address (optionally with a trailing dotted IPv4 and a zone)
 * into its 16 bytes. Working on bytes rather than on the text is what keeps
 * the checks below independent of spelling: `::ffff:127.0.0.1`,
 * `::ffff:7f00:1` and `0:0:0:0:0:ffff:7f00:0001` are the same address.
 */
export function parseIPv6(ip: string): Uint8Array | null {
  let address = ip.toLowerCase();
  const zone = address.indexOf("%");
  if (zone !== -1) address = address.slice(0, zone);

  let tail: number[] = [];
  const lastColon = address.lastIndexOf(":");
  if (lastColon !== -1 && address.slice(lastColon + 1).includes(".")) {
    const v4 = ipv4ToInt(address.slice(lastColon + 1));
    if (v4 === null) return null;
    tail = [(v4 >>> 16) & 0xffff, v4 & 0xffff];
    address = address.slice(0, lastColon + 1);
    if (!address.endsWith("::")) address = address.slice(0, -1);
  }

  const halves = address.split("::");
  if (halves.length > 2) return null;
  const parse = (part: string) =>
    part === "" ? [] : part.split(":").map((g) => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : NaN));
  const head = parse(halves[0]!);
  const rest = halves.length === 2 ? parse(halves[1]!) : [];
  if ([...head, ...rest].some((n) => Number.isNaN(n))) return null;

  const total = head.length + rest.length + tail.length;
  let groups: number[];
  if (halves.length === 2) {
    if (total > 7) return null;
    groups = [...head, ...new Array<number>(8 - total).fill(0), ...rest, ...tail];
  } else {
    if (total !== 8) return null;
    groups = [...head, ...tail];
  }

  const bytes = new Uint8Array(16);
  groups.forEach((g, i) => {
    bytes[i * 2] = g >> 8;
    bytes[i * 2 + 1] = g & 0xff;
  });
  return bytes;
}

function v4At(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset]! << 24) >>> 0) +
    (bytes[offset + 1]! << 16) +
    (bytes[offset + 2]! << 8) +
    bytes[offset + 3]!
  );
}

function startsWith(bytes: Uint8Array, prefix: number[], bits: number): boolean {
  for (let bit = 0; bit < bits; bit++) {
    const byte = bit >> 3;
    const mask = 0x80 >> (bit & 7);
    if ((bytes[byte]! & mask) !== ((prefix[byte] ?? 0) & mask)) return false;
  }
  return true;
}

function embeddedV4(bytes: Uint8Array, offset: number, label: string): string | null {
  const reason = describeBlockedV4Int(v4At(bytes, offset));
  return reason ? `${label} of ${reason}` : null;
}

function describeBlockedV6(ip: string): string | null {
  const b = parseIPv6(ip);
  if (!b) return "malformed address";

  // Prefixes that carry an IPv4 address are judged by that address, so a
  // public NAT64 or 6to4 destination still works while 127.0.0.1 or
  // 169.254.169.254 dressed up as IPv6 does not.
  if (startsWith(b, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff], 96)) {
    return describeBlockedV4Int(v4At(b, 12));
  }
  if (startsWith(b, [0, 0x64, 0xff, 0x9b], 96)) {
    return embeddedV4(b, 12, "NAT64");
  }
  if (startsWith(b, [0x20, 0x02], 16)) {
    return embeddedV4(b, 2, "6to4");
  }

  if (startsWith(b, [], 127)) return "loopback / unspecified";
  // ::a.b.c.d, the deprecated IPv4-compatible form. Nothing legitimate uses
  // it, and some stacks still route it as IPv4.
  if (startsWith(b, [], 96)) return "IPv4-compatible";
  // ::ffff:0:a.b.c.d (RFC 2765 IPv4-translated).
  if (startsWith(b, [0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0], 96)) return "IPv4-translated";
  // Local-use NAT64 (RFC 8215): an operator picks where the IPv4 address
  // sits inside it, so it cannot be judged by its embedded address.
  if (startsWith(b, [0, 0x64, 0xff, 0x9b, 0, 0x01], 48)) return "local-use NAT64";
  if (startsWith(b, [0x01, 0x00, 0, 0, 0, 0, 0, 0], 64)) return "discard-only";
  if (startsWith(b, [0xfc], 7)) return "unique-local";
  if (startsWith(b, [0xfe, 0x80], 10)) return "link-local";
  if (startsWith(b, [0xfe, 0xc0], 10)) return "site-local";
  if (startsWith(b, [0xff], 8)) return "multicast";

  // Only global unicast (2000::/3) is reachable at all; within it, carve out
  // the special-purpose blocks. Teredo (2001::/32) hides an obfuscated IPv4
  // and sits inside 2001::/23.
  if (!startsWith(b, [0x20], 3)) return "reserved";
  if (startsWith(b, [0x20, 0x01, 0x00], 23)) return "IETF protocol assignments";
  if (startsWith(b, [0x20, 0x01, 0x0d, 0xb8], 32)) return "documentation";
  if (startsWith(b, [0x3f, 0xff], 20)) return "documentation";
  return null;
}

export function describeBlockedAddress(ip: string): string | null {
  const family = isIP(ip);
  if (family === 4) return describeBlockedV4(ip);
  if (family === 6) return describeBlockedV6(ip);
  return "malformed address";
}

export type ResolvedAddress = { address: string; family: number };
export type Resolver = (host: string) => Promise<ResolvedAddress[]>;

const systemResolver: Resolver = (host) => dnsLookup(host, { all: true });

type CheckedUrl = {
  url: URL;
  /** The vetted addresses to connect to, or null to resolve normally. */
  addresses: ResolvedAddress[] | null;
};

async function checkUrl(raw: string, resolve: Resolver): Promise<CheckedUrl> {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new BlockedUrlError("That is not a valid URL");
  }

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new BlockedUrlError("Only http:// and https:// URLs are allowed");
  }
  // Credentials in a webhook URL are almost always an attempt to reach
  // something that should not be reachable.
  if (url.username || url.password) {
    throw new BlockedUrlError("Credentials in the URL are not allowed");
  }

  // Self-hosters legitimately post to a Mattermost or Gotify on their own LAN,
  // so this is an explicit opt-in rather than a silent block.
  if (env.ALLOW_PRIVATE_WEBHOOKS) return { url, addresses: null };

  const host = url.hostname.replace(/^\[|\]$/g, "");

  const literal = isIP(host);
  if (literal) {
    const reason = describeBlockedAddress(host);
    if (reason) {
      throw new BlockedUrlError(`That address is not allowed (${reason})`);
    }
    return { url, addresses: [{ address: host, family: literal }] };
  }

  let addresses: ResolvedAddress[];
  try {
    addresses = await resolve(host);
  } catch {
    throw new BlockedUrlError(`Could not resolve ${host}`);
  }
  if (addresses.length === 0) {
    throw new BlockedUrlError(`Could not resolve ${host}`);
  }

  // Every resolved address must be acceptable: one internal A record is
  // enough to make the request internal.
  for (const { address } of addresses) {
    const reason = describeBlockedAddress(address);
    if (reason) {
      throw new BlockedUrlError(
        `${host} resolves to an internal address (${reason})`,
      );
    }
  }

  return {
    url,
    addresses: addresses.map(({ address }) => ({ address, family: isIP(address) })),
  };
}

/**
 * Validates a URL and resolves it, rejecting anything internal.
 *
 * Use it to refuse a URL when it is saved. It does not make a later request
 * safe on its own: only `safeFetch` binds the connection to what was checked.
 */
export async function assertPublicUrl(raw: string, resolve: Resolver = systemResolver): Promise<URL> {
  return (await checkUrl(raw, resolve)).url;
}

/**
 * A `lookup` for http(s).request that only ever answers with the given,
 * already vetted addresses. Node calls it with `all: true` when it races
 * address families, and without it otherwise.
 */
export function pinnedLookup(addresses: ResolvedAddress[]): LookupFunction {
  return (_hostname, options, callback) => {
    const wanted = typeof options === "object" && options ? options.family : undefined;
    const family = wanted === "IPv4" ? 4 : wanted === "IPv6" ? 6 : wanted;
    const usable = family ? addresses.filter((a) => a.family === family) : addresses;
    if (usable.length === 0) {
      const err = Object.assign(new Error("no vetted address for that family"), { code: "ENOTFOUND" });
      callback(err, "", 0);
      return;
    }
    if (typeof options === "object" && options?.all) {
      (callback as unknown as (e: null, a: ResolvedAddress[]) => void)(null, usable);
    } else {
      callback(null, usable[0]!.address, usable[0]!.family);
    }
  };
}

const NULL_BODY_STATUS = new Set([101, 103, 204, 205, 304]);

type SafeFetchInit = {
  method?: string;
  headers?: HeadersInit;
  body?: string | Uint8Array | null;
  signal?: AbortSignal;
  timeoutMs?: number;
};

/**
 * One HTTP request over a connection whose peer is fixed by `addresses`.
 * The URL's hostname is kept for the Host header, SNI and certificate
 * verification, so https still checks the name the operator entered.
 */
export function pinnedRequest(
  url: URL,
  addresses: ResolvedAddress[] | null,
  init: SafeFetchInit = {},
): Promise<Response> {
  const { timeoutMs = 8000, method = "GET", body } = init;
  const signal = init.signal
    ? AbortSignal.any([init.signal, AbortSignal.timeout(timeoutMs)])
    : AbortSignal.timeout(timeoutMs);

  const headers: Record<string, string> = {};
  new Headers(init.headers).forEach((value, key) => {
    headers[key] = value;
  });
  const payload = body == null ? null : typeof body === "string" ? Buffer.from(body) : Buffer.from(body);
  if (payload && headers["content-length"] === undefined) {
    headers["content-length"] = String(payload.length);
  }

  const transport = url.protocol === "https:" ? https : http;

  return new Promise<Response>((resolve, reject) => {
    if (signal.aborted) {
      reject(signal.reason);
      return;
    }
    const req = transport.request(url, {
      method,
      headers,
      // A fresh connection per request: a pooled socket opened for the same
      // hostname earlier must not be reused, since its peer was chosen by a
      // different resolution.
      agent: false,
      ...(addresses ? { lookup: pinnedLookup(addresses) } : {}),
      signal,
    });
    req.on("error", reject);
    req.on("response", (res) => {
      const responseHeaders = new Headers();
      for (const [key, value] of Object.entries(res.headers)) {
        if (value === undefined) continue;
        for (const v of Array.isArray(value) ? value : [value]) responseHeaders.append(key, v);
      }
      const status = res.statusCode ?? 0;
      const nullBody = NULL_BODY_STATUS.has(status) || method === "HEAD";
      if (nullBody) res.resume();
      try {
        resolve(
          new Response(nullBody ? null : (Readable.toWeb(res) as ReadableStream<Uint8Array>), {
            status,
            statusText: res.statusMessage,
            headers: responseHeaders,
          }),
        );
      } catch (err) {
        res.destroy();
        reject(err);
      }
    });
    req.end(payload ?? undefined);
  });
}

/**
 * `fetch` for operator-supplied URLs.
 *
 * Redirects are never followed: a 302 to 169.254.169.254 would otherwise walk
 * straight past the check above. The connection goes to an address that was
 * checked in this call and nowhere else.
 */
export async function safeFetch(
  raw: string,
  init: SafeFetchInit = {},
  resolve: Resolver = systemResolver,
): Promise<Response> {
  const { url, addresses } = await checkUrl(raw, resolve);
  return pinnedRequest(url, addresses, init);
}
