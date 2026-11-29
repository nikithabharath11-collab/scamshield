/*
 * ScamShield API — single Lambda behind an API Gateway HTTP API (payload v2).
 *   GET  /health
 *   POST /analyze   {text}                  -> verdict, score, signals, advice
 *   POST /reports   {type, city, channel, score?} -> stores anonymous report
 *   GET  /stats                             -> trends (real reports + labelled sample data)
 *   POST /explain   {text, lang}            -> optional Bedrock explanation (ENABLE_BEDROCK=true)
 */
const { analyze, SCAM_TYPES } = require("./detector.js");
const { SAMPLE_REPORTS } = require("./sample-reports.js");
const { computeStats } = require("./stats.js");
const { makeStore } = require("./store.js");

const store = makeStore();
const CHANNELS = ["sms", "whatsapp", "call", "link", "email", "other"];
const json = (statusCode, body) => ({ statusCode, headers: { "content-type": "application/json", "cache-control": "no-store" }, body: JSON.stringify(body) });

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
      return json(200, analyze(text)); // message text is NOT stored or logged
    }

    if (method === "POST" && route === "/reports") {
      const b = parse(event); if (!b) return json(400, { error: "bad json" });
      const type = SCAM_TYPES.includes(b.type) ? b.type : "other";
      const city = clean(b.city, 40);
      if (!city) return json(400, { error: "city required" });
      const channel = CHANNELS.includes(b.channel) ? b.channel : "other";
      const report = { id: (globalThis.crypto?.randomUUID?.() || Date.now().toString(36)), type, city, channel, score: Math.max(0, Math.min(100, Number(b.score) || 0)), createdAt: new Date().toISOString(), sample: false };
      await store.add(report);
      return json(201, report);
    }

    if (method === "GET" && route === "/stats") {
      const real = await store.list(500);
      return json(200, { ...computeStats([...real, ...SAMPLE_REPORTS]), note: "Includes 40 SAMPLE (demo) reports, flagged sample:true." });
    }

    if (method === "POST" && route === "/explain") {
      if (process.env.ENABLE_BEDROCK !== "true") return json(404, { error: "explain disabled" });
      const b = parse(event); if (!b || !b.text) return json(400, { error: "text required" });
      const result = analyze(b.text);
      const text = await explainWithBedrock(String(b.text), result, b.lang === "hi" ? "hi" : "en");
      return json(200, { text });
    }
    return json(404, { error: "not found" });
  } catch (e) {
    console.error("handler error", e && e.message);
    return json(500, { error: "internal error" });
  }
};
