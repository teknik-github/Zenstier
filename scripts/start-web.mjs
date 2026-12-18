// Production dashboard launcher: `next start` on an explicit address.
//
// The bind address comes from ZENSTIER_WEB_HOST (default 127.0.0.1) and the
// port from ZENSTIER_WEB_PORT (default 3020), read from the environment or
// .env. A shell default in package.json could not see .env, which Next only
// loads after it has bound. Loopback by default: the dashboard belongs behind
// a TLS reverse proxy (with TRUSTED_PROXIES), and a client that reaches Next
// directly can forge X-Forwarded-For. Set ZENSTIER_WEB_HOST=0.0.0.0 (or a
// LAN/VPN address) only on purpose.
import "dotenv/config";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const host = process.env.ZENSTIER_WEB_HOST?.trim() || "127.0.0.1";
const port = process.env.ZENSTIER_WEB_PORT?.trim() || "3020";
if (!/^\d{1,5}$/.test(port)) {
  console.error(`ZENSTIER_WEB_PORT must be a port number, got "${port}"`);
  process.exit(1);
}

const next = fileURLToPath(new URL("../node_modules/.bin/next", import.meta.url));
console.log(`Starting the dashboard on ${host}:${port} (ZENSTIER_WEB_HOST / ZENSTIER_WEB_PORT)`);
const child = spawn(next, ["start", "-H", host, "-p", port, ...process.argv.slice(2)], {
  stdio: "inherit",
});
for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) {
  process.on(signal, () => child.kill(signal));
}
child.on("exit", (code, signal) => {
  if (signal) process.kill(process.pid, signal);
  else process.exit(code ?? 1);
});
