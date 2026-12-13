/*
 * ScamShield API — single Lambda behind an API Gateway HTTP API (payload v2).
 *   GET  /health
 *   POST /analyze   {text}                  -> verdict, score, signals, advice
 *   POST /reports   {type, city, channel, score?} -> stores anonymous report
 *   GET  /stats                             -> trends (real reports + labelled sample data)
 *   GET  /lookup?id=<UPI ID, phone, upi://pay link or SMS sender>[&claimedAs=bank|govt|delivery|other]
 *                                           -> Red / Amber / Grey verdict: reports (hashed IDs only) + zero-report checks
 *   POST /report    {id, type, deviceId, claimedAs?, city?} -> one-tap report of a number / UPI ID / sender
 *   POST /dispute   {id, note?, deviceId}   -> "This is my number, I'm not a scammer"
 *   POST /explain   {text, lang}            -> optional Bedrock explanation (ENABLE_BEDROCK=true)
 */
const crypto = require("crypto");
const { analyze, extractIds, normalizeId, maskId, SCAM_TYPES } = require("./detector.js");
const { SAMPLE_REPORTS } = require("./sample-reports.js");
const { computeStats } = require("./stats.js");
const { makeStore } = require("./store.js");
const IdIntel = require("./idintel.js");

const store = makeStore();
const CHANNELS = ["sms", "whatsapp", "call", "link", "email", "other"];

// Same policy for the API and for HTML served by this function.
// camera=(self) and microphone=(self) stay allowed: QR scan uses the camera, read-aloud uses speech.
const SECURITY_CSP = [
  "default-src 'self'",
  "base-uri 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "form-action 'self'",
  "script-src 'self' https://cdn.jsdelivr.net 'wasm-unsafe-eval'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  "connect-src 'self' https://cdn.jsdelivr.net https://*.execute-api.ap-south-1.amazonaws.com https://tessdata.projectnaptha.com",
  "worker-src 'self' blob:",
  "media-src 'self' blob:",
].join("; ");

function securityHeaders(https = true) {
  const headers = {
    "content-security-policy": SECURITY_CSP + (https ? "; upgrade-insecure-requests" : ""),
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(self), microphone=(self), geolocation=()",
  };
  if (https) headers["strict-transport-security"] = "max-age=63072000; includeSubDomains";
  return headers;
}
const json = (statusCode, body, extra) => ({
  statusCode,
  headers: { ...securityHeaders(true), "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...(extra || {}) },
  body: JSON.stringify(body),
});
const textOut = (statusCode, contentType, body) => ({
  statusCode,
  headers: { ...securityHeaders(true), "content-type": contentType, "cache-control": "public, max-age=3600" },
  body,
});

function headerMap(event) {
  const out = {};
  for (const [k, v] of Object.entries(event && event.headers || {})) out[String(k).toLowerCase()] = v;
  return out;
}
function isTestMode(event, body) {
  const flag = String(headerMap(event)["x-test-mode"] || "").toLowerCase();
  return !!(body && (body.test === true || body.test === "true" || body.test === 1)) || flag === "1" || flag === "true";
}
function clientIp(event) {
  const h = headerMap(event);
  return (event.requestContext && event.requestContext.http && event.requestContext.http.sourceIp) || String(h["x-forwarded-for"] || "").split(",")[0].trim() || "local";
}
function publicOrigin(event) {
  const h = headerMap(event);
  const proto = h["x-forwarded-proto"] || "https";
  const host = h.host || "localhost";
  return proto + "://" + host;
}

// Lightweight guard so a burst of identical demo reports cannot inflate live stats.
// Double-submits from the app reuse one idempotency key. Test-mode reports never reach this.
const reportHits = new Map();
const reportMemo = new Map();
function rateLimited(ip) {
  const now = Date.now();
  const arr = (reportHits.get(ip) || []).filter((t) => now - t < 10 * 60 * 1000);
  if (arr.length >= 20) { reportHits.set(ip, arr); return true; }
  arr.push(now);
  reportHits.set(ip, arr);
  return false;
}

const idHash = (n) => crypto.createHmac("sha256", process.env.ID_SALT || "scamshield-ids-v1").update(n.kind + ":" + n.value).digest("hex").slice(0, 40);
// Anonymous device ID (random UUID from the browser) or the network address -> one-way hash. Never stored raw.
function reporterHash(b, event) {
  const dev = String((b && b.deviceId) || headerMap(event)["x-device-id"] || "").replace(/[^A-Za-z0-9-]/g, "").slice(0, 64);
  const src = dev.length >= 8 ? "dev:" + dev : "ip:" + clientIp(event);
  return crypto.createHash("sha256").update((process.env.ID_SALT || "scamshield-ids-v1") + "|reporter|" + src).digest("hex").slice(0, 32);
}
const REPORT_MAX = 5, REPORT_WINDOW = 24 * 3600 * 1000;
const LIMIT_MSG = "You've reached the limit of 5 reports in 24 hours from this device. Thank you for helping keep others safe — please try again tomorrow.";
async function lookupInfo(n, claimedAs) {
  const intel = IdIntel.inspect(n, { claimedAs });
  let stored = { reports: 0 };
  try { stored = await store.getId(idHash(n)); } catch (e) { console.error("id lookup failed", e && e.message); }
  const r = IdIntel.mergeRep(stored, IdIntel.sampleFor(n));
  const v = IdIntel.verdict(intel, r);
  return {
    kind: n.kind, sub: n.sub, badge: intel.badge, label: intel.label, masked: intel.masked,
    reports: r.reports, distinctReporters: r.distinctReporters, topType: r.topType, lastReportedAt: r.lastReportedAt,
    cities: r.cities, disputes: r.disputes, sample: r.sample,
    verdictLevel: v.level, title: v.title, headline: v.headline, reasons: v.reasons, info: v.info, advice: v.advice, notes: v.notes,
    link: intel.link ? { pn: intel.link.pn, am: intel.link.am } : null,
  };
}
async function idReports(ids, text) {
  const claim = IdIntel.inferClaim(text);
  return Promise.all(ids.slice(0, 5).map(async (x) => {
    const n = IdIntel.normalize(x.raw || x.value);
    return n ? lookupInfo(n, claim) : { kind: x.kind, masked: maskId(x), reports: 0, verdictLevel: "grey" };
  }));
}

// ---- Static frontend over HTTPS (used while CloudFront is unavailable) ----
// The function fetches files from the public S3 website endpoint and returns them through API Gateway.
function staticMeta(key) {
  const base = String(key || "").split("?")[0];
  if (base === "/manifest.json") return { type: "application/manifest+json; charset=utf-8", cache: "public, max-age=300" };
  if (base === "/sw.js") return { type: "application/javascript; charset=utf-8", cache: "no-cache" };
  const ext = (base.match(/\.[a-z0-9]+$/i) || [""])[0].toLowerCase();
  const types = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".json": "application/json; charset=utf-8",
    ".xml": "application/xml; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
  };
  return { type: types[ext] || "", cache: "public, max-age=300" };
}
const siteCache = new Map();
async function serveSite(route, event) {
  const origin = (process.env.SITE_ORIGIN || "").replace(/\/$/, "");
  let key = route === "/" ? "/index.html" : route;
  if (!/^\/[A-Za-z0-9._\/-]{1,200}$/.test(key) || key.includes("..")) return json(404, { error: "not found" });
  const canon = publicOrigin(event || {}) + "/";
  const cacheKey = canon + key;
  const hit = siteCache.get(cacheKey);
  if (hit && Date.now() - hit.at < 60000) return hit.res;
  let r = await fetch(origin + key);
  if (r.status === 404 && !/\.[a-z0-9]+$/i.test(key)) r = await fetch(origin + "/index.html"); // SPA fallback
  if (!r.ok) return json(r.status === 404 ? 404 : 502, { error: "not found" });
  let body = Buffer.from(await r.arrayBuffer());
  const meta = staticMeta(key);
  const fetched = r.headers.get("content-type") || "";
  const ctype = meta.type || fetched || "application/octet-stream";
  if (/html/i.test(ctype)) body = Buffer.from(body.toString("utf8").replaceAll("__CANONICAL__", canon));
  const res = { statusCode: 200, isBase64Encoded: true, body: body.toString("base64"),
    headers: { ...securityHeaders(true), "content-type": ctype, "cache-control": meta.cache } };
  if (key !== "/sw.js") siteCache.set(cacheKey, { at: Date.now(), res });
  return res;
}

function parse(event) {
  if (!event.body) return {};
  try { return JSON.parse(event.isBase64Encoded ? Buffer.from(event.body, "base64").toString("utf8") : event.body); } catch { return null; }
}
const clean = (s, n) => String(s || "").replace(/[<>\u0000-\u001f]/g, "").trim().slice(0, n);

async function explainWithBedrock(text, result, lang) {
  if (process.env.ENABLE_BEDROCK !== "true") return null;
  const { BedrockRuntimeClient, ConverseCommand } = require("@aws-sdk/client-bedrock-runtime");
  const client = new BedrockRuntimeClient({});
  const prompt = `You help Indian families spot scams. A rule engine rated this message "${result.verdict}" (score ${result.score}/100) with signals: ${result.signals.map((s) => s.id).join(", ") || "none"}.
Explain in ${lang === "hi" ? "simple Hindi (Devanagari)" : "simple English"} for an elderly parent, in at most 5 short bullet points: what the trick is, why it is dangerous, and exactly what to do (never share OTP/PIN, call 1930 if money lost, report on sancharsaathi.gov.in Chakshu). Do not invent facts. Message:\n"""${text.slice(0, 1500)}"""`;
  const out = await client.send(new ConverseCommand({
    modelId: process.env.BEDROCK_MODEL_ID || "apac.amazon.nova-lite-v1:0",
    messages: [{ role: "user", content: [{ text: prompt }] }],
    inferenceConfig: { maxTokens: 400, temperature: 0.2 },
  }));
  return out.output?.message?.content?.map((c) => c.text).join("") || null;
}

// Gray-zone only (score 20–60). Clear scam and clear safe results never call Bedrock.
async function bedrockGray(text, result) {
  const { BedrockRuntimeClient, ConverseCommand } = require("@aws-sdk/client-bedrock-runtime");
  const client = new BedrockRuntimeClient({});
  const prompt = `You help Indian families spot SMS and WhatsApp scams. A local rule engine scored this message ${result.score}/100 (${result.verdict}). Signals: ${result.signals.map((s) => s.id).join(", ") || "none"}.
Reply with JSON only, no markdown: {"risk": <integer 0-100>, "note": "<one short sentence>"}.
Raise risk when the message asks for money, a code, or secrecy while pretending to be a bank, relative, police, TRAI or courier. Do not invent facts that are not in the message.
Message:\n"""${String(text).slice(0, 1200)}"""`;
  const out = await client.send(new ConverseCommand({
    modelId: process.env.BEDROCK_MODEL_ID || "apac.amazon.nova-lite-v1:0",
    messages: [{ role: "user", content: [{ text: prompt }] }],
    inferenceConfig: { maxTokens: 180, temperature: 0 },
  }));
  const raw = out.output?.message?.content?.map((c) => c.text).join("") || "";
  const m = raw.match(/\{[\s\S]*\}/);
  if (!m) return null;
  try { return JSON.parse(m[0]); } catch { return null; }
}
function withTimeout(p, ms) {
  return Promise.race([p.then((v) => v, () => null), new Promise((resolve) => setTimeout(() => resolve(null), ms))]);
}
function mergeBedrock(result, hint) {
  if (!hint || result.score < 20 || result.score > 60) return result;
  const risk = Number(hint.risk);
  if (!Number.isFinite(risk)) return result;
  const clamped = Math.max(0, Math.min(100, risk));
  let score = Math.round(result.score * 0.65 + clamped * 0.35);
  if (result.signals.length) score = Math.max(25, score);
  else score = Math.min(score, 20);
  score = Math.min(100, score);
  const verdict = result.signals.length ? (score >= 60 ? "scam" : "suspicious") : (score >= 25 ? "suspicious" : "safe");
  return {
    ...result, score, verdict,
    secondPass: { ...(result.secondPass || {}), applied: true, bedrock: true, bedrockRisk: Math.round(clamped), note: String(hint.note || "").slice(0, 240) },
  };
}

exports.handler = async (event) => {
  const method = event.requestContext?.http?.method || event.httpMethod || "GET";
  const route = (event.rawPath || event.path || "/").replace(/^\/(api|prod)(?=\/)/, "").replace(/\/$/, "") || "/";
  try {
    if (method === "OPTIONS") return { statusCode: 204, headers: securityHeaders(true) };
    if (method === "GET" && route === "/health") return json(200, { ok: true, engine: "rules-v2", bedrock: process.env.ENABLE_BEDROCK === "true" });
    if (method === "GET" && route === "/robots.txt") {
      const origin = publicOrigin(event);
      return textOut(200, "text/plain; charset=utf-8", "User-agent: *\nAllow: /\n\nSitemap: " + origin + "/sitemap.xml\n");
    }
    if (method === "GET" && route === "/sitemap.xml") {
      const origin = publicOrigin(event).replace(/[<>"']/g, "");
      return textOut(200, "application/xml; charset=utf-8", "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n  <url><loc>" + origin + "/</loc></url>\n</urlset>\n");
    }

    if (method === "POST" && route === "/analyze") {
      const b = parse(event); if (!b) return json(400, { error: "bad json" });
      const text = String(b.text || "");
      if (!text.trim()) return json(400, { error: "text required" });
      if (text.length > 4000) return json(413, { error: "text too long (max 4000 chars)" });
      let result = analyze(text); // message text is NOT stored or logged
      const testMode = isTestMode(event, b);
      if (testMode) result.test = true;
      else if (result.score >= 20 && result.score <= 60 && process.env.ENABLE_BEDROCK === "true") {
        const hint = await withTimeout(bedrockGray(text, result), 2500);
        if (hint) result = mergeBedrock(result, hint);
      }
      const ids = [...extractIds(text), ...IdIntel.extractForeign(text)];
      result.ids = ids.map((n) => ({ kind: n.kind, value: n.value, span: [n.start, n.end] }));
      if (testMode) result.idReports = [];
      else { try { result.idReports = await idReports(ids, text); } catch (e) { console.error("id lookup failed", e && e.message); result.idReports = []; } }
      return json(200, result);
    }

    if (method === "POST" && route === "/reports") {
      const b = parse(event); if (!b) return json(400, { error: "bad json" });
      const type = SCAM_TYPES.includes(b.type) ? b.type : "other";
      const city = clean(b.city, 40);
      if (!city) return json(400, { error: "city required" });
      const channel = CHANNELS.includes(b.channel) ? b.channel : "other";
      const report = { id: (globalThis.crypto?.randomUUID?.() || Date.now().toString(36)), type, city, channel, score: Math.max(0, Math.min(100, Number(b.score) || 0)), createdAt: new Date().toISOString(), sample: false };
      if (isTestMode(event, b)) return json(200, { ...report, test: true, stored: false, ids: [] });
      const ip = clientIp(event);
      const idem = String(headerMap(event)["x-idempotency-key"] || b.clientReportId || "").slice(0, 80);
      if (idem && reportMemo.has(ip + ":" + idem)) return json(201, reportMemo.get(ip + ":" + idem));
      if (rateLimited(ip)) return json(429, { error: "too many reports from this network, try again shortly" });
      const reporter = reporterHash(b, event);
      const quota = await store.takeQuota(reporter, REPORT_MAX, REPORT_WINDOW);
      if (!quota.ok) return json(429, { error: "rate_limited", message: LIMIT_MSG, retryAt: quota.retryAt });
      await store.add(report);
      // optional: suspect UPI IDs / phone numbers from the message -> pseudonymous counters (hash only)
      const ids = [...new Map((Array.isArray(b.ids) ? b.ids : []).slice(0, 5).map((x) => normalizeId(x) || IdIntel.normalize(x)).filter(Boolean).map((n) => [n.kind + n.value, n])).values()];
      const counted = [];
      for (const n of ids) {
        try { counted.push({ kind: n.kind, masked: IdIntel.mask(n), ...(await store.bumpId(idHash(n), n.kind, { type, city, reporter })) }); }
        catch (e) { console.error("id count failed", e && e.message); } // never lose the report itself
      }
      const saved = { ...report, ids: counted, stored: true };
      if (idem) reportMemo.set(ip + ":" + idem, saved);
      return json(201, saved);
    }

    if (method === "GET" && route === "/stats") {
      const real = await store.list(500);
      return json(200, { ...computeStats([...real, ...SAMPLE_REPORTS]), note: "Includes 40 SAMPLE (demo) reports, flagged sample:true." });
    }

    if (route === "/lookup" && (method === "GET" || method === "POST")) {
      const q = method === "GET" ? (event.queryStringParameters || {}) : (parse(event) || {});
      const n = IdIntel.normalize(q.id);
      if (!n) return json(400, { error: "enter a phone number, a UPI ID (name@bank), a upi://pay link or an SMS sender like VM-SBIBNK-S" });
      return json(200, await lookupInfo(n, String(q.claimedAs || "")));
    }

    if (method === "POST" && route === "/report") {
      const b = parse(event); if (!b) return json(400, { error: "bad json" });
      const n = IdIntel.normalize(b.id);
      if (!n) return json(400, { error: "enter a phone number, UPI ID or SMS sender to report" });
      if (n.sub === "helpline") return json(400, { error: "official helplines cannot be reported" });
      const type = SCAM_TYPES.includes(b.type) ? b.type : "other";
      const city = clean(b.city, 40);
      if (isTestMode(event, b)) return json(200, { ok: true, test: true, stored: false, ...(await lookupInfo(n, String(b.claimedAs || ""))) });
      if (rateLimited(clientIp(event))) return json(429, { error: "rate_limited", message: LIMIT_MSG });
      const reporter = reporterHash(b, event);
      const quota = await store.takeQuota(reporter, REPORT_MAX, REPORT_WINDOW);
      if (!quota.ok) return json(429, { error: "rate_limited", message: LIMIT_MSG, retryAt: quota.retryAt });
      await store.bumpId(idHash(n), n.kind, { type, city, reporter });
      return json(201, { ok: true, stored: true, remaining: Math.max(0, REPORT_MAX - quota.count), ...(await lookupInfo(n, String(b.claimedAs || ""))) });
    }

    if (method === "POST" && route === "/dispute") {
      const b = parse(event); if (!b) return json(400, { error: "bad json" });
      const n = IdIntel.normalize(b.id);
      if (!n) return json(400, { error: "enter the phone number, UPI ID or sender you want to dispute" });
      const note = clean(b.note, 300);
      if (isTestMode(event, b)) return json(200, { ok: true, test: true, stored: false, masked: IdIntel.mask(n) });
      const quota = await store.takeQuota("dispute:" + reporterHash(b, event), 3, REPORT_WINDOW);
      if (!quota.ok) return json(429, { error: "rate_limited", message: "You've already sent 3 disputes in 24 hours. We'll review them — please try again tomorrow." });
      const id = (globalThis.crypto?.randomUUID?.() || Date.now().toString(36));
      await store.addDispute(idHash(n), n.kind, { id, note });
      return json(201, { ok: true, stored: true, masked: IdIntel.mask(n), disputeId: id,
        message: "Dispute recorded for " + IdIntel.mask(n) + ". It is shown next to the reports and reviewed. A number is only marked 'Known scam' after 3 or more different people report it, every report expires automatically after 180 days, and one device can report at most 5 times a day." });
    }

    if (method === "POST" && route === "/explain") {
      if (process.env.ENABLE_BEDROCK !== "true") return json(404, { error: "explain disabled" });
      const b = parse(event); if (!b || !b.text) return json(400, { error: "text required" });
      const result = analyze(b.text);
      const text = await explainWithBedrock(String(b.text), result, b.lang === "hi" ? "hi" : "en");
      return json(200, { text });
    }
    if (method === "GET" && process.env.SITE_ORIGIN) return await serveSite(route === "/" ? "/" : (event.rawPath || route), event);
    return json(404, { error: "not found" });
  } catch (e) {
    console.error("handler error", e && e.message);
    return json(500, { error: "internal error" });
  }
};

exports.staticMeta = staticMeta;
exports.securityHeaders = securityHeaders;
exports.mergeBedrock = mergeBedrock;
exports.isTestMode = isTestMode;
exports.SECURITY_CSP = SECURITY_CSP;
