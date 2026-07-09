/**
 * Next.js configuration for the Comet dashboard.
 *
 * Read-only guarantees enforced here:
 *   - `output: "standalone"` so the deployment artifact is self-contained.
 *   - telemetry is disabled via env + config.
 *   - no external image domains are whitelisted (images: only self/data:).
 *   - strict CSP is applied in `middleware.ts`.
 */
process.env.NEXT_TELEMETRY_DISABLED = "1";

/** @type {import('next').NextConfig} */
const nextConfig = {
  output: "standalone",
  reactStrictMode: true,
  poweredByHeader: false,
  // telemetry: disabled (NEXT_TELEMETRY_DISABLED=1 above; no telemetry field used)
  images: {
    remotePatterns: [],
    unoptimized: true,
  },
  experimental: {
    // no external fetch, no remote dev overlays
  },
};

module.exports = nextConfig;
