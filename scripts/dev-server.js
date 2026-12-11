#!/usr/bin/env node
/*
 * Local dev server: serves frontend/ and routes /api/* to the REAL Lambda handler
 * (backend/src/index.js) with an API Gateway HTTP API v2-shaped event.
 * Storage falls back to .localdata/reports.json (no AWS needed).
 *   node scripts/dev-server.js [port]      (OFFLINE=1 => /api returns 503 to demo offline mode)
 */
const http = require("http"), fs = require("fs"), path = require("path");
const { handler } = require("../backend/src/index.js");
const { withSecurity } = require("../backend/src/headers.js");
const root = path.join(__dirname, "../frontend");
const port = Number(process.argv[2] || process.env.PORT || 5173);
const types = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".json": "application/json", ".png": "image/png", ".txt": "text/plain; charset=utf-8", ".xml": "application/xml; charset=utf-8" };

function send(res, code, headers, body) {
  res.writeHead(code, withSecurity(headers, { hsts: false }));
  if (body && body.pipe) return body.pipe(res);
  res.end(body || "");
}

http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://x");
  if (url.pathname.startsWith("/api/")) {
    if (process.env.OFFLINE === "1") { send(res, 503, { "content-type": "text/plain" }, ""); return; }
    let body = ""; for await (const c of req) body += c;
    const out = await handler({ rawPath: url.pathname.replace(/^\/api/, "") || "/", queryStringParameters: Object.fromEntries(url.searchParams), requestContext: { http: { method: req.method, sourceIp: req.socket.remoteAddress } }, body: body || undefined, headers: req.headers });
    const headers = Object.assign({}, out.headers || {});
    delete headers["strict-transport-security"];
    res.writeHead(out.statusCode, headers);
    if (out.isBase64Encoded) return res.end(Buffer.from(out.body || "", "base64"));
    return res.end(out.body || "");
  }
  const rel = url.pathname === "/" ? "/index.html" : url.pathname;
  const p = path.join(root, path.normalize(rel));
  if (!p.startsWith(root) || !fs.existsSync(p) || fs.statSync(p).isDirectory()) { send(res, 404, { "content-type": "text/plain; charset=utf-8" }, "not found"); return; }
  let data = fs.readFileSync(p);
  if (/\.(html|xml|txt)$/.test(p)) {
    const origin = "http://" + (req.headers.host || "localhost:" + port);
    data = Buffer.from(String(data).replaceAll("__CANONICAL__", origin));
  }
  send(res, 200, { "content-type": types[path.extname(p)] || "application/octet-stream" }, data);
}).listen(port, () => console.log(`ScamShield dev server: http://localhost:${port}  (API at /api)`));
