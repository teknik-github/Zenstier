import "server-only";
import { env } from "@/server/config/env";
import { logger } from "@/server/infrastructure/logger/logger";
import type { OsvRecord } from "@/lib/vuln/severity";

/**
 * Client for the OSV API (https://google.github.io/osv.dev/api/).
 *
 * The base URL is operator configuration (VULN_OSV_URL), like
 * TELEGRAM_API_BASE, so this uses plain fetch rather than safe-fetch: a
 * mirror on the operator's own network is a legitimate target. Requests carry
 * only ecosystem, package name and version (querybatch) or an advisory id
 * (vulns/{id}); nothing about devices, hostnames or teams.
 */

const log = logger.child({ module: "osv" });

/** OSV accepts at most 1000 queries per querybatch. */
export const OSV_BATCH_SIZE = 1000;
const REQUEST_TIMEOUT_MS = 30_000;
const MAX_ATTEMPTS = 4;
const MAX_BACKOFF_MS = 30_000;
/** Pages followed for one package before giving up on the rest. */
const MAX_PAGES = 20;

export class OsvError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OsvError";
  }
}

export interface OsvQuery {
  ecosystem: string;
  name: string;
  version: string;
}

export interface OsvVulnRef {
  id: string;
  modified: string | null;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function retryDelay(res: Response | null, attempt: number): number {
  const header = res?.headers.get("retry-after");
  if (header && /^\d+$/.test(header.trim())) return Math.min(Number(header) * 1000, MAX_BACKOFF_MS);
  return Math.min(1000 * 2 ** attempt, MAX_BACKOFF_MS);
}

/**
 * One OSV call with a timeout, retried with backoff on network errors, 429
 * and 5xx. Returns null on 404.
 */
async function osvFetch(path: string, body?: unknown): Promise<unknown> {
  const url = `${env.VULN_OSV_URL.replace(/\/+$/, "")}${path}`;
  let lastError = "no attempt";
  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
    let res: Response | null = null;
    try {
      res = await fetch(url, {
        method: body === undefined ? "GET" : "POST",
        headers: {
          accept: "application/json",
          ...(body === undefined ? {} : { "content-type": "application/json" }),
          "user-agent": "zenstier-vuln-scan",
        },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        redirect: "error",
      });
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
    if (res) {
      if (res.ok) return res.json();
      if (res.status === 404) return null;
      lastError = `HTTP ${res.status}`;
      if (res.status !== 429 && res.status < 500) throw new OsvError(`OSV refused the request (${lastError})`);
      await res.body?.cancel().catch(() => {});
    }
    if (attempt < MAX_ATTEMPTS - 1) {
      const wait = retryDelay(res, attempt);
      log.warn("osv request failed, retrying", { path: path.split("/").slice(0, 3).join("/"), error: lastError, waitMs: wait });
      await sleep(wait);
    }
  }
  throw new OsvError(`OSV unreachable (${lastError})`);
}

function refsOf(value: unknown): OsvVulnRef[] {
  const vulns = (value as { vulns?: unknown })?.vulns;
  if (!Array.isArray(vulns)) return [];
  const out: OsvVulnRef[] = [];
  for (const v of vulns) {
    const id = (v as { id?: unknown })?.id;
    const modified = (v as { modified?: unknown })?.modified;
    if (typeof id === "string" && id.length <= 200) {
      out.push({ id, modified: typeof modified === "string" ? modified : null });
    }
  }
  return out;
}

/**
 * Advisory ids for each query, in order. A package with more advisories than
 * one batch page is followed page by page through /v1/query.
 */
export async function queryBatch(queries: readonly OsvQuery[]): Promise<OsvVulnRef[][]> {
  const out: OsvVulnRef[][] = [];
  for (let i = 0; i < queries.length; i += OSV_BATCH_SIZE) {
    const chunk = queries.slice(i, i + OSV_BATCH_SIZE);
    const body = {
      queries: chunk.map((q) => ({ package: { ecosystem: q.ecosystem, name: q.name }, version: q.version })),
    };
    const res = (await osvFetch("/v1/querybatch", body)) as { results?: unknown[] } | null;
    const results = Array.isArray(res?.results) ? res.results : null;
    if (!results || results.length !== chunk.length) {
      throw new OsvError("OSV returned a malformed querybatch response");
    }
    for (let k = 0; k < chunk.length; k++) {
      const refs = refsOf(results[k]);
      let token = (results[k] as { next_page_token?: unknown })?.next_page_token;
      for (let page = 0; typeof token === "string" && token && page < MAX_PAGES; page++) {
        const q = chunk[k]!;
        const next = (await osvFetch("/v1/query", {
          package: { ecosystem: q.ecosystem, name: q.name },
          version: q.version,
          page_token: token,
        })) as { next_page_token?: unknown } | null;
        refs.push(...refsOf(next));
        token = next?.next_page_token;
      }
      out.push(refs);
    }
  }
  return out;
}

/** One advisory in full, or null if OSV no longer has it. */
export async function getVuln(id: string): Promise<OsvRecord | null> {
  const res = (await osvFetch(`/v1/vulns/${encodeURIComponent(id)}`)) as OsvRecord | null;
  if (!res || typeof res !== "object" || typeof res.id !== "string") return null;
  return res;
}
