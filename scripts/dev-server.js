#!/usr/bin/env node
/*
 * Local dev server: serves frontend/ and routes /api/* to the REAL Lambda handler
 * (backend/src/index.js) with an API Gateway HTTP API v2-shaped event.
 * Storage falls back to .localdata/reports.json (no AWS needed).
 *   node scripts/dev-server.js [port]      (OFFLINE=1 => /api returns 503 to demo offline mode)
 */
const http = require("http"), fs = require("fs"), path = require("path");
const { handler, securityHeaders } = require("../backend/src/index.js");
const root = path.join(__dirname, "../frontend");
const port = Number(process.argv[2] || process.env.PORT || 5173);
const types = { ".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".json": "application/json; charset=utf-8", ".xml": "application/xml; charset=utf-8", ".txt": "text/plain; charset=utf-8", ".png": "image/png" };

// Local HTTP must not send HSTS or upgrade-insecure-requests, or the browser will refuse localhost.
function localHeaders(extra, html) {
  const headers = { ...securityHeaders(false), ...extra };
  if (html) headers["content-security-policy"] = String(headers["content-security-policy"] || "").replace(/; upgrade-insecure-requests/g, "");
  return headers;
}

http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://x");
  if (url.pathname === "/robots.txt" || url.pathname === "/sitemap.xml" || url.pathname.startsWith("/api/")) {
    if (process.env.OFFLINE === "1" && url.pathname.startsWith("/api/")) { res.writeHead(503, localHeaders({})); return res.end(); }
    let body = ""; for await (const c of req) body += c;
    const rawPath = url.pathname.startsWith("/api/") ? url.pathname.replace(/^\/api/, "") || "/" : url.pathname;
    const out = await handler({ rawPath, queryStringParameters: Object.fromEntries(url.searchParams), requestContext: { http: { method: req.method } }, body: body || undefined, headers: { ...req.headers, "x-forwarded-proto": "http" } });
    const headers = { ...(out.headers || {}) };
    delete headers["strict-transport-security"];
    if (headers["content-security-policy"]) headers["content-security-policy"] = headers["content-security-policy"].replace(/; upgrade-insecure-requests/g, "");
    res.writeHead(out.statusCode, headers);
    return res.end(out.isBase64Encoded ? Buffer.from(out.body, "base64") : (out.body || ""));
  }
  const p = path.join(root, path.normalize(url.pathname === "/" ? "/index.html" : url.pathname));
  if (!p.startsWith(root) || !fs.existsSync(p) || fs.statSync(p).isDirectory()) { res.writeHead(404, localHeaders({})); return res.end("not found"); }
  let data = fs.readFileSync(p);
  const ext = path.extname(p);
  const name = path.basename(p);
  let type = types[ext] || "application/octet-stream";
  let cache = "public, max-age=300";
  if (name === "manifest.json") type = "application/manifest+json; charset=utf-8";
  if (name === "sw.js") { type = "application/javascript; charset=utf-8"; cache = "no-cache"; }
  if (ext === ".html") data = Buffer.from(data.toString("utf8").replaceAll("__CANONICAL__", "http://" + (req.headers.host || "localhost") + "/"));
  res.writeHead(200, localHeaders({ "content-type": type, "cache-control": cache }, ext === ".html"));
  res.end(data);
}).listen(port, () => console.log(`ScamShield dev server: http://localhost:${port}  (API at /api)`));
