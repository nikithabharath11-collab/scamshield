#!/usr/bin/env node
/*
 * Local dev server: serves frontend/ and routes /api/* to the REAL Lambda handler
 * (backend/src/index.js) with an API Gateway HTTP API v2-shaped event.
 * Storage falls back to .localdata/reports.json (no AWS needed).
 *   node scripts/dev-server.js [port]      (OFFLINE=1 => /api returns 503 to demo offline mode)
 */
const http = require("http"), fs = require("fs"), path = require("path");
const { handler } = require("../backend/src/index.js");
const root = path.join(__dirname, "../frontend");
const port = Number(process.argv[2] || process.env.PORT || 5173);
const types = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css", ".svg": "image/svg+xml", ".json": "application/json", ".png": "image/png" };

http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://x");
  if (url.pathname.startsWith("/api/")) {
    if (process.env.OFFLINE === "1") { res.writeHead(503); return res.end(); }
    let body = ""; for await (const c of req) body += c;
    const out = await handler({ rawPath: url.pathname.replace(/^\/api/, ""), queryStringParameters: Object.fromEntries(url.searchParams), requestContext: { http: { method: req.method } }, body: body || undefined, headers: req.headers });
    res.writeHead(out.statusCode, out.headers || {}); return res.end(out.body || "");
  }
  const p = path.join(root, path.normalize(url.pathname === "/" ? "/index.html" : url.pathname));
  if (!p.startsWith(root) || !fs.existsSync(p) || fs.statSync(p).isDirectory()) { res.writeHead(404); return res.end("not found"); }
  res.writeHead(200, { "content-type": types[path.extname(p)] || "application/octet-stream" });
  fs.createReadStream(p).pipe(res);
}).listen(port, () => console.log(`ScamShield dev server: http://localhost:${port}  (API at /api)`));
