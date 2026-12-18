/**
 * SSRF guard suite.
 *
 * A webhook URL is set with `device:update`, and a team Owner is not the
 * server administrator — so an unguarded URL would let a team member make the
 * server POST to its own network. Run after any change to safe-fetch.ts.
 */
import "dotenv/config";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  assertPublicUrl,
  BlockedUrlError,
  describeBlockedAddress,
  pinnedLookup,
  pinnedRequest,
  safeFetch,
  type Resolver,
} from "../src/server/infrastructure/net/safe-fetch";

let pass = 0, fail = 0;
function check(ok: boolean, label: string) {
  if (ok) pass++; else fail++;
  console.log(`  ${ok ? "✓" : "✗"} ${label}`);
}
async function blocked(url: string, why: string) {
  try {
    await assertPublicUrl(url);
    console.log(`  ✗ ALLOWED ${url}  (${why})`); fail++;
  } catch (e) {
    console.log(`  ✓ ${url.padEnd(46)} ${(e as Error).message}`); pass++;
  }
}
async function allowed(url: string) {
  try { await assertPublicUrl(url); console.log(`  ✓ ${url} allowed`); pass++; }
  catch (e) { console.log(`  ✗ BLOCKED ${url}: ${(e as Error).message}`); fail++; }
}

async function main() {
  console.log("Cloud metadata and loopback:");
  await blocked("http://169.254.169.254/latest/meta-data/", "AWS/GCP metadata");
  await blocked("http://[fd00::1]/", "unique-local v6");
  await blocked("http://127.0.0.1:5480/", "postgres on loopback");
  await blocked("http://localhost:6385/", "redis via hostname");
  await blocked("http://[::1]:3020/", "loopback v6");
  await blocked("http://0.0.0.0/", "this host");

  console.log("\nPrivate ranges:");
  await blocked("http://10.0.0.5/hook", "RFC1918 10/8");
  await blocked("http://172.16.4.4/hook", "RFC1918 172.16/12");
  await blocked("http://192.168.1.104:3020/", "the Zenstier host itself");
  await blocked("http://100.64.1.1/", "CGNAT");

  console.log("\nEvasion attempts:");
  await blocked("http://[::ffff:127.0.0.1]/", "ipv4-mapped loopback");
  await blocked("http://[::ffff:169.254.169.254]/", "ipv4-mapped metadata");
  await blocked("http://[::ffff:a9fe:a9fe]/", "ipv4-mapped metadata, hex form");
  await blocked("http://[::ffff:10.0.0.1]/", "ipv4-mapped private");
  await blocked("http://2130706433/", "decimal-encoded 127.0.0.1");
  await blocked("http://user:pass@example.com/", "credentials in URL");
  await blocked("file:///etc/passwd", "non-http scheme");
  await blocked("gopher://127.0.0.1:5480/_x", "gopher scheme");

  console.log("\nIPv6 forms that carry an internal IPv4 address:");
  await blocked("http://[0:0:0:0:0:ffff:7f00:0001]/", "ipv4-mapped loopback, full form");
  await blocked("http://[64:ff9b::7f00:1]/", "NAT64 of loopback");
  await blocked("http://[64:ff9b::169.254.169.254]/", "NAT64 of metadata, dotted");
  await blocked("http://[64:ff9b::a00:1]/", "NAT64 of 10.0.0.1");
  await blocked("http://[64:ff9b:1::a9fe:a9fe]/", "local-use NAT64");
  await blocked("http://[2002:7f00:1::1]/", "6to4 of loopback");
  await blocked("http://[2002:a9fe:a9fe::]/", "6to4 of metadata");
  await blocked("http://[2002:c0a8:101::1]/", "6to4 of 192.168.1.1");
  await blocked("http://[::7f00:1]/", "IPv4-compatible loopback");
  await blocked("http://[::8.8.8.8]/", "IPv4-compatible, even public");
  await blocked("http://[::ffff:0:7f00:1]/", "IPv4-translated");
  await blocked("http://[2001::7f00:1]/", "Teredo");
  await blocked("http://[2001:db8::1]/", "documentation");
  await blocked("http://[100::1]/", "discard-only");
  await blocked("http://[fec0::1]/", "site-local");
  await blocked("http://[fe80::1%25eth0]/", "link-local with zone");
  await blocked("http://[ff02::1]/", "multicast");
  await blocked("http://[4000::1]/", "outside global unicast");

  console.log("\nOther special-purpose IPv4:");
  await blocked("http://198.18.0.1/", "benchmarking");
  await blocked("http://224.0.0.1/", "multicast");
  await blocked("http://255.255.255.255/", "broadcast");
  await blocked("http://192.0.2.10/", "documentation");
  await blocked("http://203.0.113.10/", "documentation");
  await blocked("http://192.88.99.1/", "6to4 relay");

  console.log("\nLegitimate destinations:");
  await allowed("http://[2606:4700:4700::1111]/");
  await allowed("http://[64:ff9b::808:808]/");
  await allowed("http://[2002:808:808::1]/");
  await allowed("http://[::ffff:8.8.8.8]/");
  await allowed("https://hooks.slack.com/services/T000/B000/xxx");
  await allowed("https://discord.com/api/webhooks/1/abc");

  console.log("\nRange classification spot-checks:");
  for (const [ip, expect] of [["8.8.8.8", null], ["169.254.169.254", "link-local / cloud metadata"], ["172.15.0.1", null], ["172.16.0.1", "private network"], ["172.32.0.1", null], ["fe80::1%eth0", "link-local"], ["::", "loopback / unspecified"], ["::ffff:7f00:1", "loopback"], ["2a00:1450:4001::200e", null], ["1.2.3", "malformed address"], ["01.2.3.4", "malformed address"]] as [string, string|null][]) {
    const got = describeBlockedAddress(ip);
    const ok = got === expect;
    if (ok) pass++; else fail++;
    console.log(`  ${ok ? "✓" : "✗"} ${ip.padEnd(16)} -> ${got ?? "allowed"}`);
  }

  await connectionPinning();

  console.log(`\n${fail === 0 ? "✓" : "✗"} ${pass} passed, ${fail} failed`);
  process.exit(fail === 0 ? 0 : 1);
}
async function listen<T extends http.Server>(server: T): Promise<number> {
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  return (server.address() as AddressInfo).port;
}

/**
 * DNS rebinding: the resolver answers with a public address when the URL is
 * checked and 127.0.0.1 afterwards. The connection must go to the address
 * that was checked, so a server on loopback never sees the request.
 */
async function connectionPinning() {
  console.log("\nConnection is bound to the checked address (DNS rebinding):");
  const hits: { url?: string; host?: string; body: string }[] = [];
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      hits.push({ url: req.url, host: req.headers.host, body });
      if (req.url === "/redirect") {
        res.writeHead(302, { location: `http://127.0.0.1:${port}/secret` }).end();
      } else if (req.url === "/empty") {
        res.writeHead(204).end();
      } else {
        res.writeHead(200, { "content-type": "text/plain" }).end("pong");
      }
    });
  });
  const port = await listen(server);

  try {
    let calls = 0;
    const rebinding: Resolver = async () => {
      calls++;
      return calls === 1
        ? [{ address: "1.1.1.1", family: 4 }]
        : [{ address: "127.0.0.1", family: 4 }];
    };
    let outcome = "no error";
    try {
      const r = await safeFetch(`http://rebind.test:${port}/`, { timeoutMs: 1500 }, rebinding);
      outcome = `HTTP ${r.status}`;
      await r.body?.cancel();
    } catch (e) {
      outcome = (e as Error).name;
    }
    check(calls === 1, `resolver consulted once, not again at connect time (calls=${calls})`);
    check(hits.length === 0, `loopback server never reached (outcome: ${outcome})`);

    const mixed: Resolver = async () => [
      { address: "93.184.215.14", family: 4 },
      { address: "127.0.0.1", family: 4 },
    ];
    try {
      await safeFetch(`http://mixed.test:${port}/`, { timeoutMs: 1500 }, mixed);
      check(false, "a host with one internal A record is refused");
    } catch (e) {
      check(e instanceof BlockedUrlError, `a host with one internal A record is refused (${(e as Error).message})`);
    }

    const sixToFour: Resolver = async () => [{ address: "2002:7f00:1::1", family: 6 }];
    try {
      await safeFetch(`http://v6.test:${port}/`, { timeoutMs: 1500 }, sixToFour);
      check(false, "AAAA record with 6to4 loopback is refused");
    } catch (e) {
      check(e instanceof BlockedUrlError, `AAAA record with 6to4 loopback is refused (${(e as Error).message})`);
    }

    // The pinned transport itself: hostname kept for Host, body and status
    // passed through, redirects returned rather than followed.
    hits.length = 0;
    const pinned = [{ address: "127.0.0.1", family: 4 }];
    const r = await pinnedRequest(new URL(`http://pinned.test:${port}/hook`), pinned, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "hi" }),
    });
    const text = await r.text();
    check(r.status === 200 && text === "pong", `pinned request answered (${r.status} ${text})`);
    check(hits[0]?.host === `pinned.test:${port}`, `Host header is the URL's hostname (${hits[0]?.host})`);
    check(hits[0]?.body === '{"text":"hi"}', "request body delivered");

    const empty = await pinnedRequest(new URL(`http://pinned.test:${port}/empty`), pinned);
    check(empty.status === 204 && empty.body === null, "204 has a null body");

    hits.length = 0;
    const redirect = await pinnedRequest(new URL(`http://pinned.test:${port}/redirect`), pinned);
    check(redirect.status === 302, `redirect returned, not followed (${redirect.status})`);
    check(!hits.some((h) => h.url === "/secret"), "redirect target never requested");

    const lookup = pinnedLookup([
      { address: "93.184.215.14", family: 4 },
      { address: "2606:4700:4700::1111", family: 6 },
    ]);
    const all = await new Promise<unknown>((res) =>
      lookup("anything", { all: true }, (_e, a) => res(a)),
    );
    check(
      JSON.stringify(all) === '[{"address":"93.184.215.14","family":4},{"address":"2606:4700:4700::1111","family":6}]',
      "pinned lookup (all) returns only the vetted addresses",
    );
    const v6 = await new Promise<unknown>((res) =>
      lookup("anything", { family: 6 }, (_e, a) => res(a)),
    );
    check(v6 === "2606:4700:4700::1111", "pinned lookup honours the requested family");
  } finally {
    server.close();
  }

  // https keeps the hostname for SNI and certificate checks, so pinning an
  // address does not weaken TLS: a certificate for another name still fails.
  let dir: string | null = null;
  try {
    dir = mkdtempSync(join(tmpdir(), "ssrf-verify-"));
    execFileSync("openssl", [
      "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
      "-nodes", "-days", "1", "-subj", "/CN=other.test",
      "-keyout", join(dir, "key.pem"), "-out", join(dir, "cert.pem"),
    ], { stdio: "ignore" });
  } catch {
    console.log("  - openssl unavailable, TLS case skipped");
    if (dir) rmSync(dir, { recursive: true, force: true });
    return;
  }
  const seen: string[] = [];
  const tls = https.createServer(
    {
      key: readFileSync(join(dir, "key.pem")),
      cert: readFileSync(join(dir, "cert.pem")),
      SNICallback: (name, cb) => {
        seen.push(name);
        cb(null);
      },
    },
    (_req, res) => res.end("tls"),
  );
  const tlsPort = await listen(tls);
  try {
    await pinnedRequest(new URL(`https://sni.test:${tlsPort}/`), [{ address: "127.0.0.1", family: 4 }], { timeoutMs: 3000 });
    check(false, "untrusted certificate refused over a pinned connection");
  } catch (e) {
    check(true, `untrusted certificate refused over a pinned connection (${(e as NodeJS.ErrnoException).code ?? (e as Error).message})`);
  }
  check(seen[0] === "sni.test", `SNI carries the URL's hostname (${seen[0]})`);
  tls.close();
  rmSync(dir, { recursive: true, force: true });
}

main();
