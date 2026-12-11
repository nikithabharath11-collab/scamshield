/*
 * ScamShield API — single Lambda behind an API Gateway HTTP API (payload v2).
 *   GET  /health
 *   POST /analyze   {text}                  -> verdict, score, signals, advice
 *   POST /reports   {type, city, channel, score?} -> stores anonymous report
 *   GET  /stats                             -> trends (real reports + labelled sample data)
 *   GET  /lookup?id=<UPI ID or phone>       -> how many times it was reported (hashed, no raw IDs stored)
 *   POST /explain   {text, lang}            -> optional Bedrock explanation (ENABLE_BEDROCK=true)
 */
const crypto = require("crypto");
const { analyze, extractIds, normalizeId, maskId, SCAM_TYPES, mergeGrayZone, parseModelVerdict } = require("./detector.js");
const { SAMPLE_REPORTS } = require("./sample-reports.js");
const { computeStats } = require("./stats.js");
const { makeStore } = require("./store.js");

const store = makeStore();
const CHANNELS = ["sms", "whatsapp", "call", "link", "email", "other"];
// Document CSP: same-origin app, tesseract.js from jsDelivr (screenshot OCR), blob workers,
// data-URL alert cards, and inline style attributes used by the result meter.
const CSP_DOC = [
  "default-src 'self'",
  "script-src 'self' https://cdn.jsdelivr.net 'wasm-unsafe-eval'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  "connect-src 'self' https://cdn.jsdelivr.net https://tessdata.projectnaptha.com https://*.execute-api.ap-south-1.amazonaws.com https://*.cloudfront.net",
  "worker-src 'self' blob:",
  "media-src 'self' blob:",
  "object-src 'none'",
  "base-uri 'self'",
  "frame-ancestors 'none'",
  "form-action 'self'",
].join("; ");
function securityHeaders(contentType) {
  const html = /text\/html/i.test(contentType || "");
  return {
    "x-frame-options": "DENY",
    "strict-transport-security": "max-age=63072000; includeSubDomains",
    "permissions-policy": "camera=(self), microphone=(self), geolocation=()",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "content-security-policy": html ? CSP_DOC : "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
  };
}
const json = (statusCode, body) => ({ statusCode, headers: Object.assign({ "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }, securityHeaders("application/json")), body: JSON.stringify(body) });
const textOut = (statusCode, body, contentType) => ({ statusCode, headers: Object.assign({ "content-type": contentType, "cache-control": "public, max-age=3600" }, securityHeaders(contentType)), body });

function headerOf(event, name) {
  const h = event.headers || {};
  const want = name.toLowerCase();
  for (const k of Object.keys(h)) if (k.toLowerCase() === want) return h[k];
  return "";
}
function isTestMode(event, body) {
  if (/^(1|true|yes)$/i.test(String(headerOf(event, "x-test-mode") || "").trim())) return true;
  return !!(body && (body.test === true || body.test === 1 || body.test === "true"));
}
function publicBase(event) {
  const host = String(headerOf(event, "host") || event.requestContext?.domainName || "").split(",")[0].trim();
  if (!host) return "";
  const proto = String(headerOf(event, "x-forwarded-proto") || "https").split(",")[0].trim() || "https";
  return proto + "://" + host;
}
function robotsBody(event) {
  const base = publicBase(event);
  return ["User-agent: *", "Allow: /", "", base ? "Sitemap: " + base + "/sitemap.xml" : "Sitemap: /sitemap.xml", ""].join("\n");
}
function sitemapBody(event) {
  const loc = (publicBase(event) || "https://localhost") + "/";
  return '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n  <url><loc>' + loc.replace(/&/g, "&amp;") + "</loc><changefreq>weekly</changefreq></url>\n</urlset>\n";
}

const rateBuckets = new Map();
function allowCount(ip) {
  const now = Date.now();
  const key = ip || "local";
  let arr = (rateBuckets.get(key) || []).filter((t) => now - t < 10 * 60 * 1000);
  if (arr.length >= 30) { rateBuckets.set(key, arr); return false; }
  arr.push(now);
  rateBuckets.set(key, arr);
  if (rateBuckets.size > 500) { const first = rateBuckets.keys().next().value; rateBuckets.delete(first); }
  return true;
}

const idHash = (n) => crypto.createHmac("sha256", process.env.ID_SALT || "scamshield-ids-v1").update(n.kind + ":" + n.value).digest("hex").slice(0, 40);
async function idReports(ids) {
  return Promise.all(ids.slice(0, 5).map(async (n) => ({ kind: n.kind, masked: maskId(n), ...(await store.getId(idHash(n))) })));
}

// ---- Static frontend over HTTPS (used while CloudFront is unavailable) ----
// The function fetches files from the public S3 website endpoint and returns them through API Gateway.
const siteCache = new Map();
async function serveSite(route) {
  const origin = (process.env.SITE_ORIGIN || "").replace(/\/$/, "");
  let key = route === "/" ? "/index.html" : route;
  if (!/^\/[A-Za-z0-9._\/-]{1,200}$/.test(key) || key.includes("..")) return json(404, { error: "not found" });
  const hit = siteCache.get(key);
  if (hit && Date.now() - hit.at < 60000) return hit.res;
  let r = await fetch(origin + key);
  if (r.status === 404 && !/\.[a-z0-9]+$/i.test(key)) r = await fetch(origin + "/index.html"); // SPA fallback
  if (!r.ok) return json(r.status === 404 ? 404 : 502, { error: "not found" });
  const body = Buffer.from(await r.arrayBuffer());
  const type = r.headers.get("content-type") || "application/octet-stream";
  const res = { statusCode: 200, isBase64Encoded: true, body: body.toString("base64"),
    headers: Object.assign({ "content-type": type, "cache-control": "public, max-age=300" }, securityHeaders(type)) };
  siteCache.set(key, { at: Date.now(), res });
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

async function grayZoneBedrock(text, result) {
  const { BedrockRuntimeClient, ConverseCommand } = require("@aws-sdk/client-bedrock-runtime");
  const client = new BedrockRuntimeClient({});
  const intents = (result.secondPass && result.secondPass.intents) || [];
  const prompt = `You classify one message for people in India who may be facing a scam. Reply with one JSON object only, no markdown: {"verdict":"scam"|"suspicious"|"safe","scamType":"otp|fastag|family|kyc|electricity|parcel|upi|lottery|job|refund|digital_arrest|investment|loan|phishing_link|apk|other","reason":"one short sentence"}.
Rules already scored it ${result.score}/100 (${result.verdict}). Signals: ${result.signals.map((s) => s.id).join(", ") || "none"}. Intent groups: ${intents.join(", ") || "none"}.
Use scam when it asks for money, a one-time code, or impersonates a bank, family member, police or agency. Never answer safe if it asks for an OTP, PIN, CVV or a payment. Do not invent facts.
Message:
"""${String(text).slice(0, 1500)}"""`;
  const out = await client.send(new ConverseCommand({
    modelId: process.env.BEDROCK_MODEL_ID || "apac.amazon.nova-lite-v1:0",
    messages: [{ role: "user", content: [{ text: prompt }] }],
    inferenceConfig: { maxTokens: 180, temperature: 0 },
  }), { abortSignal: AbortSignal.timeout(4000) });
  return out.output?.message?.content?.map((c) => c.text).join("") || null;
}

async function maybeGrayZone(text, result, testMode) {
  if (testMode || !result.grayZone || process.env.ENABLE_BEDROCK !== "true") return result;
  try {
    const ai = parseModelVerdict(await grayZoneBedrock(text, result));
    return ai ? mergeGrayZone(result, ai) : result;
  } catch (e) {
    console.error("gray-zone bedrock failed", e && e.message);
    return result;
  }
}

exports.handler = async (event) => {
  const method = event.requestContext?.http?.method || event.httpMethod || "GET";
  const route = (event.rawPath || event.path || "/").replace(/^\/(api|prod)(?=\/)/, "").replace(/\/$/, "") || "/";
  try {
    if (method === "OPTIONS") return { statusCode: 204, headers: securityHeaders("application/json") };
    const read = method === "GET" || method === "HEAD";
    if (read && route === "/health") return json(200, { ok: true, engine: "rules-v2", bedrock: process.env.ENABLE_BEDROCK === "true" });
    if (read && route === "/robots.txt") return textOut(200, method === "HEAD" ? "" : robotsBody(event), "text/plain; charset=utf-8");
    if (read && route === "/sitemap.xml") return textOut(200, method === "HEAD" ? "" : sitemapBody(event), "application/xml; charset=utf-8");

    if (method === "POST" && route === "/analyze") {
      const b = parse(event); if (!b) return json(400, { error: "bad json" });
      const text = String(b.text || "");
      if (!text.trim()) return json(400, { error: "text required" });
      if (text.length > 4000) return json(413, { error: "text too long (max 4000 chars)" });
      const testMode = isTestMode(event, b);
      let result = analyze(text); // message text is NOT stored or logged
      result = await maybeGrayZone(text, result, testMode);
      const ids = extractIds(text);
      result.ids = ids.map((n) => ({ kind: n.kind, value: n.value, span: [n.start, n.end] }));
      try { result.idReports = await idReports(ids); } catch (e) { console.error("id lookup failed", e && e.message); result.idReports = []; }
      result.test = testMode;
      result.counted = false;
      if (!testMode) {
        const ip = event.requestContext?.http?.sourceIp || headerOf(event, "x-forwarded-for").split(",")[0].trim() || "local";
        if (allowCount(ip)) {
          try {
            const fp = crypto.createHash("sha256").update(text.trim().toLowerCase()).digest("hex").slice(0, 32);
            result.counted = await store.claimCheck(fp);
          } catch (e) { console.error("check count failed", e && e.message); }
        }
      }
      return json(200, result);
    }

    if (method === "POST" && route === "/reports") {
      const b = parse(event); if (!b) return json(400, { error: "bad json" });
      const type = SCAM_TYPES.includes(b.type) ? b.type : "other";
      const city = clean(b.city, 40);
      if (!city) return json(400, { error: "city required" });
      const channel = CHANNELS.includes(b.channel) ? b.channel : "other";
      const report = { id: (globalThis.crypto?.randomUUID?.() || Date.now().toString(36)), type, city, channel, score: Math.max(0, Math.min(100, Number(b.score) || 0)), createdAt: new Date().toISOString(), sample: false };
      if (isTestMode(event, b)) return json(200, { ok: true, stored: false, test: true, type, city, channel, score: report.score });
      await store.add(report);
      // optional: suspect UPI IDs / phone numbers from the message -> pseudonymous counters (hash only)
      const ids = [...new Map((Array.isArray(b.ids) ? b.ids : []).slice(0, 5).map((x) => normalizeId(x)).filter(Boolean).map((n) => [n.kind + n.value, n])).values()];
      const counted = [];
      for (const n of ids) {
        try { counted.push({ kind: n.kind, masked: maskId(n), ...(await store.bumpId(idHash(n), n.kind)) }); }
        catch (e) { console.error("id count failed", e && e.message); } // never lose the report itself
      }
      return json(201, { ...report, ids: counted });
    }

    if (read && route === "/stats") {
      const real = await store.list(500);
      let checks = 0;
      try { checks = await store.checkCount(); } catch (e) { console.error("check count read failed", e && e.message); }
      return json(200, { ...computeStats([...real, ...SAMPLE_REPORTS]), checks, note: "Includes 40 SAMPLE (demo) reports, flagged sample:true. checks counts distinct messages, not test-mode or repeat checks." });
    }

    if (route === "/lookup" && (method === "GET" || method === "POST")) {
      const raw = method === "GET" ? (event.queryStringParameters || {}).id : (parse(event) || {}).id;
      const n = normalizeId(raw);
      if (!n) return json(400, { error: "enter a UPI ID (name@bank) or a 10-digit Indian mobile number" });
      const c = await store.getId(idHash(n));
      return json(200, { kind: n.kind, masked: maskId(n), reports: c.reports, lastReportedAt: c.lastAt });
    }

    if (method === "POST" && route === "/explain") {
      if (process.env.ENABLE_BEDROCK !== "true") return json(404, { error: "explain disabled" });
      const b = parse(event); if (!b || !b.text) return json(400, { error: "text required" });
      const result = analyze(b.text);
      const text = await explainWithBedrock(String(b.text), result, b.lang === "hi" ? "hi" : "en");
      return json(200, { text });
    }
    if (read && process.env.SITE_ORIGIN) return await serveSite(route === "/" ? "/" : (event.rawPath || route));
    return json(404, { error: "not found" });
  } catch (e) {
    console.error("handler error", e && e.message);
    return json(500, { error: "internal error" });
  }
};
exports.securityHeaders = securityHeaders;
