// muse-relay: tiny Cloudflare Worker + Durable Object command queue.
//
// The PC agent long-polls OUTBOUND (GET /poll, AGENT_TOKEN), so no inbound
// port, no Tailscale, no port forwarding. The controller posts commands
// (POST /command, CONTROLLER_TOKEN) and reads results (GET /result?id=).
// Two different tokens: leaking one does not grant the other role.
//
// Deploy:
//   cd relay && npx wrangler deploy
//   npx wrangler secret put AGENT_TOKEN       # same as agent relay_token
//   npx wrangler secret put CONTROLLER_TOKEN  # controller only, keep secret

function authed(req, expected) {
  const got = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  if (!expected || got.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < got.length; i++) diff |= got.charCodeAt(i) ^ expected.charCodeAt(i);
  return diff === 0;
}

const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json" } });

export class Relay {
  constructor(state) {
    this.state = state;
    this.queue = []; // pending commands
    this.results = new Map(); // id -> result (also persisted)
    this.waiters = []; // resolve fns for long-poll
  }

  async fetch(req) {
    const url = new URL(req.url);
    if (url.pathname === "/command" && req.method === "POST") {
      const cmd = await req.json().catch(() => null);
      if (!cmd || typeof cmd.action !== "string") return json({ error: "bad command" }, 400);
      const id = crypto.randomUUID();
      this.queue.push({ id, action: cmd.action, params: cmd.params || {} });
      const waiter = this.waiters.shift();
      if (waiter) waiter();
      return json({ id });
    }
    if (url.pathname === "/poll" && req.method === "GET") {
      if (this.queue.length === 0) {
        await Promise.race([
          new Promise((r) => this.waiters.push(r)),
          new Promise((r) => setTimeout(r, 25000)),
        ]);
      }
      const cmd = this.queue.shift();
      if (!cmd) return new Response(null, { status: 204 });
      return json(cmd);
    }
    if (url.pathname === "/result" && req.method === "POST") {
      const body = await req.json().catch(() => null);
      if (!body || !body.id) return json({ error: "bad result" }, 400);
      this.results.set(body.id, body);
      // Persist only small results (DO value limit); screenshots stay in memory.
      try {
        if (JSON.stringify(body).length < 100000)
          await this.state.storage.put("result:" + body.id, body);
      } catch (_) {}
      // Keep storage bounded: results are read within seconds normally.
      if (this.results.size > 100) {
        const first = this.results.keys().next().value;
        this.results.delete(first);
        await this.state.storage.delete("result:" + first);
      }
      return json({ ok: true });
    }
    if (url.pathname === "/result" && req.method === "GET") {
      const id = url.searchParams.get("id");
      let result = this.results.get(id);
      if (!result) result = await this.state.storage.get("result:" + id);
      if (!result) return json({ pending: true }, 202);
      return json(result);
    }
    return json({ error: "not found" }, 404);
  }
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname === "/health") return json({ ok: true });
    const isAgent = url.pathname === "/poll" || (url.pathname === "/result" && req.method === "POST");
    const isController =
      url.pathname === "/command" || (url.pathname === "/result" && req.method === "GET");
    if (isAgent && !authed(req, env.AGENT_TOKEN)) return json({ error: "unauthorized" }, 401);
    if (isController && !authed(req, env.CONTROLLER_TOKEN))
      return json({ error: "unauthorized" }, 401);
    if (!isAgent && !isController) return json({ error: "not found" }, 404);
    const stub = env.RELAY.get(env.RELAY.idFromName("main"));
    return stub.fetch(req);
  },
};
