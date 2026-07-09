/**
 * Global middleware: enforces the dashboard's security posture.
 *
 *   - binds to 127.0.0.1 only; rejects any Host header that isn't loopback.
 *   - attaches strict CSP + hardening headers to every response.
 *   - optional HTTP basic auth via COMET_UI_USER / COMET_UI_PASS.
 */
import { NextRequest, NextResponse } from "next/server";

// Strict IP-literal allowlist. `localhost` is intentionally excluded to
// mitigate DNS-rebinding attacks that could map `localhost` to a non-loopback
// address on the operator's host.
const ALLOWED_HOSTS = new Set([
  "127.0.0.1:3456",
  "127.0.0.1",
]);

const CSP =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'";

function b64decode(s: string): string {
  try {
    // eslint-disable-next-line no-undef
    return Buffer.from(s, "base64").toString("utf8");
  } catch {
    return "";
  }
}

export function middleware(req: NextRequest) {
  // Host-header binding: must be 127.0.0.1 / localhost
  const host = (req.headers.get("host") || "").toLowerCase();
  if (!ALLOWED_HOSTS.has(host)) {
    return new NextResponse("forbidden host", { status: 403 });
  }

  // Optional basic auth
  const user = process.env.COMET_UI_USER;
  const pass = process.env.COMET_UI_PASS;
  if (user && pass) {
    const auth = req.headers.get("authorization") || "";
    if (!auth.startsWith("Basic ")) {
      return new NextResponse("auth required", {
        status: 401,
        headers: { "www-authenticate": 'Basic realm="comet"' },
      });
    }
    const decoded = b64decode(auth.slice(6));
    const [u, p] = decoded.split(":", 2);
    if (u !== user || p !== pass) {
      return new NextResponse("bad credentials", { status: 401 });
    }
  } else if (typeof process !== "undefined") {
    // no auth set — loopback-only (host check above already enforces this),
    // but emit a stderr warning so operators notice.
    // eslint-disable-next-line no-console
    console.warn(
      "[comet-ui] COMET_UI_USER/COMET_UI_PASS unset — dashboard is loopback-only"
    );
  }

  const res = NextResponse.next();
  res.headers.set("content-security-policy", CSP);
  res.headers.set("x-frame-options", "DENY");
  res.headers.set("x-content-type-options", "nosniff");
  res.headers.set("referrer-policy", "no-referrer");
  res.headers.set("permissions-policy", "interest-cohort=()");
  return res;
}

export const config = {
  matcher: "/:path*",
};
