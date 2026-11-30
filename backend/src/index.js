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
const { analyze, extractIds, normalizeId, maskId, SCAM_TYPES } = require("./detector.js");
const { SAMPLE_REPORTS } = require("./sample-reports.js");
const { computeStats } = require("./stats.js");
const { makeStore } = require("./store.js");

const store = makeStore();
const CHANNELS = ["sms", "whatsapp", "call", "link", "email", "other"];
const json = (statusCode, body) => ({ statusCode, headers: { "content-type": "application/json", "cache-control": "no-store" }, body: JSON.stringify(body) });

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
  const res = { statusCode: 200, isBase64Encoded: true, body: body.toString("base64"),
    headers: { "content-type": r.headers.get("content-type") || "application/octet-stream", "cache-control": "public, max-age=300",
      "x-content-type-options": "nosniff", "referrer-policy": "strict-origin-when-cross-origin" } };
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

exports.handler = async (event) => {
  const method = event.requestContext?.http?.method || event.httpMethod || "GET";
  const route = (event.rawPath || event.path || "/").replace(/^\/(api|prod)(?=\/)/, "").replace(/\/$/, "") || "/";
  try {
    if (method === "OPTIONS") return { statusCode: 204, headers: {} };
    if (method === "GET" && route === "/health") return json(200, { ok: true, engine: "rules-v1", bedrock: process.env.ENABLE_BEDROCK === "true" });

    if (method === "POST" && route === "/analyze") {
      const b = parse(event); if (!b) return json(400, { error: "bad json" });
      const text = String(b.text || "");
      if (!text.trim()) return json(400, { error: "text required" });
      if (text.length > 4000) return json(413, { error: "text too long (max 4000 chars)" });
      const result = analyze(text); // message text is NOT stored or logged
      const ids = extractIds(text);
      result.ids = ids.map((n) => ({ kind: n.kind, value: n.value, span: [n.start, n.end] }));
      try { result.idReports = await idReports(ids); } catch (e) { console.error("id lookup failed", e && e.message); result.idReports = []; }
      return json(200, result);
    }

    if (method === "POST" && route === "/reports") {
      const b = parse(event); if (!b) return json(400, { error: "bad json" });
      const type = SCAM_TYPES.includes(b.type) ? b.type : "other";
      const city = clean(b.city, 40);
      if (!city) return json(400, { error: "city required" });
      const channel = CHANNELS.includes(b.channel) ? b.channel : "other";
      const report = { id: (globalThis.crypto?.randomUUID?.() || Date.now().toString(36)), type, city, channel, score: Math.max(0, Math.min(100, Number(b.score) || 0)), createdAt: new Date().toISOString(), sample: false };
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

    if (method === "GET" && route === "/stats") {
      const real = await store.list(500);
      return json(200, { ...computeStats([...real, ...SAMPLE_REPORTS]), note: "Includes 40 SAMPLE (demo) reports, flagged sample:true." });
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
    if (method === "GET" && process.env.SITE_ORIGIN) return await serveSite(route === "/" ? "/" : (event.rawPath || route));
    return json(404, { error: "not found" });
  } catch (e) {
    console.error("handler error", e && e.message);
    return json(500, { error: "internal error" });
  }
};
