import { networkInterfaces } from "node:os";
import type { NextConfig } from "next";

/**
 * Hostnames allowed to load dev-only resources (HMR and friends). Next allows
 * only localhost by default, so opening the dashboard at the machine's LAN
 * address, which is what agents and test devices use, would break the dev
 * client. This machine's own IPv4 addresses are always fine; they are read at
 * startup because DHCP moves them. DEV_ALLOWED_ORIGINS adds more, e.g. a
 * hostname or tunnel. Ignored by `next build` / `next start`.
 */
const devOrigins = [
  ...Object.values(networkInterfaces())
    .flat()
    .filter((i) => i && i.family === "IPv4" && !i.internal)
    .map((i) => i!.address),
  ...(process.env.DEV_ALLOWED_ORIGINS ?? "")
    .split(",")
    .map((h) => h.trim())
    .filter(Boolean),
];

const nextConfig: NextConfig = {
  reactCompiler: true,

  allowedDevOrigins: devOrigins,

  /**
   * gzip buffers until it has enough bytes to compress, which stalls
   * Server-Sent Events until a chunk boundary is reached. Let a reverse proxy
   * handle compression (excluding /api/events) instead.
   */
  compress: false,

  /**
   * Keep native/Node-only libraries out of the bundler.
   * `pg` and `@prisma/client` are already externalised by default.
   */
  serverExternalPackages: ["mqtt", "ioredis", "bcryptjs"],
};

export default nextConfig;
