// Receives the log archives the iDroid app sends (Settings > Send logs), keeps them 14 days.
//   POST /u        header X-Upload-Token (secret UPLOAD_TOKEN), body = the ZIP, X-Device = a short label
//   GET  /l        list      \  header Authorization: Bearer <READ_TOKEN>
//   GET  /g/<key>  download  /
const MAX = 24 * 1024 * 1024, TTL = 14 * 24 * 3600;
const eq = (a, b) => a.length === b.length && [...a].every((c, i) => c === b[i]);
export default {
  async fetch(req, env) {
    const url = new URL(req.url), p = url.pathname;
    if (req.method === "POST" && p === "/u") {
      if (!env.UPLOAD_TOKEN || !eq(req.headers.get("X-Upload-Token") || "", env.UPLOAD_TOKEN)) return new Response("no", { status: 401 });
      const len = +req.headers.get("content-length") || 0;
      if (len > MAX) return new Response("too big", { status: 413 });
      const body = await req.arrayBuffer();
      if (body.byteLength > MAX || body.byteLength < 22) return new Response("bad size", { status: 413 });
      const dev = (req.headers.get("X-Device") || "unknown").replace(/[^\w .()-]/g, "").slice(0, 60);
      const key = `${new Date().toISOString().replace(/[-:.]/g, "").slice(0, 15)}-${crypto.randomUUID().slice(0, 6)}`;
      await env.LOGS.put(key, body, { expirationTtl: TTL, metadata: { device: dev, size: body.byteLength } });
      return Response.json({ ok: true, id: key });
    }
    if (req.method === "GET" && (p === "/l" || p.startsWith("/g/"))) {
      if (!env.READ_TOKEN || !eq(req.headers.get("Authorization") || "", "Bearer " + env.READ_TOKEN)) return new Response("no", { status: 401 });
      if (p === "/l") {
        const l = await env.LOGS.list({ limit: 100 });
        return Response.json(l.keys.map(k => ({ id: k.name, ...k.metadata })));
      }
      const v = await env.LOGS.get(p.slice(3), "arrayBuffer");
      return v ? new Response(v, { headers: { "content-type": "application/zip" } }) : new Response("none", { status: 404 });
    }
    return new Response("iDroid log receiver", { status: 404 });
  },
};
