// The Worker in front of the relay container on Cloudflare Containers. It does only what the platform must:
// the public hostname and TLS (Cloudflare), a per-IP rate limit and the WAF in front, the caller's address in a
// header the relay trusts (and the client cannot set), and spreading requests over a small pool of stateless
// container instances. Every relay rule lives in the container (relay/asb_relay), so the image behaves the same on
// Cloud Run.
import { DurableObject } from "cloudflare:workers";

const INSTANCE_COUNT = 3;                       // stateless instances; any of them can serve any request
const INACTIVITY_TIMEOUT_MS = 30 * 60 * 1000;   // keep a warm instance (and its APNs connection) half an hour
const PORT = 8080;
const ROUTES = new Set(["GET /v1/health", "GET /v1/challenge", "POST /v1/attest", "POST /v1/register",
                        "POST /v1/refresh", "POST /v1/unregister", "POST /v1/push"]);
const MAX_BODY = 32 * 1024;
const CLIENT_IP_HEADER = "x-relay-client-ip";   // the relay runs with RELAY_CLIENT_IP=header:x-relay-client-ip

// Worker secrets and vars passed to the container's environment (wrangler secret put NAME).
const PASS = ["RELAY_DATABASE_URL", "RELAY_APP_IDS", "RELAY_APNS_TEAM_ID", "RELAY_APNS_KEY_ID", "RELAY_APNS_KEY",
              "RELAY_TOKEN_KEY", "RELAY_ENVIRONMENTS", "RELAY_BLOCKED_IPS", "RELAY_LOG_LEVEL"];

export class Relay extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    if (ctx.container.running) {
      void ctx.blockConcurrencyWhile(() => ctx.container.setInactivityTimeout(INACTIVITY_TIMEOUT_MS));
    }
  }

  async fetch(request) {
    // Start (and probe /v1/health) only when this instance has not seen the container ready: a warm container takes
    // each request straight through, with no extra health request in front of it.
    if (!this.ready || !this.ctx.container.running) {
      this.ready = false;
      this.starting ??= this.startAndWait()
        .then(() => { this.ready = true; })
        .finally(() => { this.starting = undefined; });
      await this.starting;
    }
    const url = new URL(request.url);
    url.protocol = "http:";
    url.host = "container";
    try {
      return await this.ctx.container.getTcpPort(PORT).fetch(new Request(url, request));
    } catch (e) {
      this.ready = false;        // the container stopped or went away: check it again on the next request
      throw e;
    }
  }

  async startAndWait() {
    const container = this.ctx.container;
    if (!container.running) {
      const env = { RELAY_CLIENT_IP: `header:${CLIENT_IP_HEADER}`, PORT: String(PORT) };
      for (const name of PASS) {
        if (this.env[name]) env[name] = this.env[name];
      }
      // Internet access: APNs (api.push.apple.com) and the Postgres host.
      container.start({ image: container.images.base, instance: "basic", enableInternet: true, env });
    }
    await container.setInactivityTimeout(INACTIVITY_TIMEOUT_MS);
    const port = container.getTcpPort(PORT);
    let last;
    for (let i = 0; i < 100; i++) {
      let status = 0;
      try {
        const r = await port.fetch("http://container/v1/health", { signal: AbortSignal.timeout(1000) });
        await r.body?.cancel();
        status = r.status;
        last = new Error(`health ${status}`);
      } catch (e) {
        last = e;                // not listening yet
      }
      if (status === 200) return;
      // 503 is a relay shutting down (SIGTERM): fail now, so the Worker answers 503 and the caller retries,
      // rather than holding the request for the whole start-up wait.
      if (status === 503) throw new Error("relay container is stopping", { cause: last });
      await scheduler.wait(200);
    }
    throw new Error("relay container did not become ready", { cause: last });
  }
}

// An IPv6 client usually holds a whole /64: count the /64, or it could rotate addresses past the limit.
function limitKey(ip) {
  if (!ip.includes(":")) return ip;
  const mapped = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (mapped) return mapped[1];                  // IPv4-mapped: the IPv4 client
  const [head, tail = ""] = ip.split("::");
  const h = head ? head.split(":") : [];
  const t = tail ? tail.split(":") : [];
  const full = ip.includes("::") ? [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill("0"), ...t] : h;
  return `${full.slice(0, 4).map((g) => g.toLowerCase().replace(/^0+(?=.)/, "")).join(":")}::/64`;
}

function refuse(status, error, headers = {}) {
  return Response.json({ error }, { status, headers: { "cache-control": "no-store", ...headers } });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!ROUTES.has(`${request.method} ${url.pathname}`) || url.search) return refuse(404, "not_found");
    const length = Number(request.headers.get("content-length") || "0");
    if (length > MAX_BODY) return refuse(413, "too_large");
    const ip = request.headers.get("cf-connecting-ip") || "unknown";
    // Coarse per-IP limit at the edge (each container instance also counts on its own).
    if (env.EDGE_LIMIT) {
      const { success } = await env.EDGE_LIMIT.limit({ key: limitKey(ip) });
      if (!success) return refuse(429, "rate_limited", { "retry-after": "60" });
    }
    const headers = new Headers(request.headers);
    headers.delete(CLIENT_IP_HEADER);
    headers.set(CLIENT_IP_HEADER, ip);
    const forwarded = new Request(request, { headers });
    const name = `instance-${Math.floor(Math.random() * INSTANCE_COUNT)}`;
    try {
      return await env.RELAY.getByName(name).fetch(forwarded);
    } catch {
      return refuse(503, "relay_unavailable", { "retry-after": "5" });
    }
  },
};
