// Fixture for dy-public-route-allowlist.yaml.

const ENROLL_HOST_PATH = "/enroll-host";
const ADMIN_PATH = "/admin";

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const method = request.method;

    // ── The listed routes ───────────────────────────────────────────────────────────────────
    // ok: dy-public-route-allowlist
    if (method === "GET" && path === "/") {
      return handleSetupPage(env);
    }
    // ok: dy-public-route-allowlist
    if (method === "GET" && path === "/health") {
      return json({ ok: true });
    }
    // ok: dy-public-route-allowlist
    if (method === "POST" && path === "/actuate") {
      return handleActuate(request, env);
    }
    // ok: dy-public-route-allowlist
    if (method === "POST" && path === ENROLL_HOST_PATH) {
      return handleEnrollHostPost(request, env);
    }
    // A method test is not a route.
    // ok: dy-public-route-allowlist
    if (method === "OPTIONS") {
      return new Response(null, { status: 204 });
    }

    // ── Routes that are not on the list ─────────────────────────────────────────────────────
    // ruleid: dy-public-route-allowlist
    if (method === "POST" && path === "/validate") {
      return handleValidate(env);
    }
    // ruleid: dy-public-route-allowlist
    if (path == "/debug") {
      return handleDebug(env);
    }
    // A listed name with a suffix is a different route.
    // ruleid: dy-public-route-allowlist
    if (path === "/healthz") {
      return json({ ok: true });
    }
    // ruleid: dy-public-route-allowlist
    if ("/whoami" === path) {
      return handleWhoami(env);
    }
    // ruleid: dy-public-route-allowlist
    if (method === "GET" && path === ADMIN_PATH) {
      return handleAdmin(env);
    }
    return json({ ok: false }, 404);
  },
};
