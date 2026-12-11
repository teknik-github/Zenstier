import "server-only";
import { headers } from "next/headers";
import { env } from "@/server/config/env";
import {
  parseTrustedProxies,
  resolveClientAddress,
  type ClientAddress,
  type TrustedProxyConfig,
} from "@/lib/ip";

/**
 * The one place a request's client address is decided. Every IP decision
 * (allowlists, blocklists, rate-limit buckets, audit rows) goes through here.
 *
 * Next.js gives route handlers and Server Actions no socket address. It only
 * fills X-Forwarded-For with the peer address when the request arrived
 * without one, so a client talking to Next directly can put anything there.
 * The header is therefore trusted only as far as TRUSTED_PROXIES says; see
 * resolveClientAddress in src/lib/ip.ts for the exact rule.
 */

export type { ClientAddress };

let cached: { raw: string; config: TrustedProxyConfig } | null = null;

/** Parsed TRUSTED_PROXIES. Re-parsed if the value changes (verify scripts flip it). */
export function trustedProxyConfig(): TrustedProxyConfig {
  const raw = env.TRUSTED_PROXIES;
  if (cached?.raw !== raw) cached = { raw, config: parseTrustedProxies(raw) };
  return cached.config;
}

/** True when a trusted proxy is configured, i.e. addresses can be verified. */
export function canVerifyClientAddress(): boolean {
  return trustedProxyConfig().mode !== "none";
}

export function clientAddress(source: Headers): ClientAddress {
  return resolveClientAddress(source.get("x-forwarded-for"), trustedProxyConfig());
}

/** The current request's client address, for Server Components and Actions. */
export async function requestClientAddress(): Promise<ClientAddress> {
  return clientAddress(await headers());
}

/**
 * Address as text for logs, audit rows and rate-limit keys. May be
 * unverified; never use it to grant access.
 */
export function clientIp(source: Headers): string {
  return clientAddress(source).ip ?? "unknown";
}
