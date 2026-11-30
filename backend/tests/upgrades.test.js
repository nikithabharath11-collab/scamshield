// Tests for the Round-1 upgrades: Kannada/Tamil rules, explainable spans, UPI/phone extraction,
// hashed report counters + /lookup, and the pre-filled complaint summary.
const test = require("node:test");
const assert = require("node:assert");
const os = require("os"), path = require("path"), fs = require("fs");
const D = require("../src/detector.js");

// ---------- 1. Kannada + Tamil ----------
const local = [
  ["ನಿಮ್ಮ ವಿದ್ಯುತ್ ಸಂಪರ್ಕ ಇಂದು ರಾತ್ರಿ ಕಡಿತಗೊಳ್ಳಲಿದೆ. ತಕ್ಷಣ 9876543210 ಗೆ ಕರೆ ಮಾಡಿ", "electricity", "kn"],
  ["ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆ ಇಂದು ಬ್ಲಾಕ್ ಆಗುತ್ತದೆ. ಕೆವೈಸಿ ಅಪ್‌ಡೇಟ್ ಮಾಡಲು ಒಟಿಪಿ ಹೇಳಿ", "kyc", "kn"],
  ["ನಾನು CBI ಅಧಿಕಾರಿ. ನಿಮ್ಮನ್ನು ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್ ಮಾಡಲಾಗಿದೆ, ಅಕ್ರಮ ಹಣ ವರ್ಗಾವಣೆ ಪ್ರಕರಣ", "digital_arrest", "kn"],
  ["உங்கள் மின் இணைப்பு இன்று இரவு துண்டிக்கப்படும். உடனே 9876543210 அழைக்கவும்", "electricity", "ta"],
  ["உங்கள் வங்கி கணக்கு முடக்கப்படும். கேஒய்சி புதுப்பிக்க ஓடிபி சொல்லுங்க", "kyc", "ta"],
  ["வீட்டிலிருந்தே தினமும் ₹3000 சம்பாதிக்கலாம்! பகுதி நேர வேலை, டெலிகிராம் குழுவில் சேருங்கள்", "job", "ta"],
];
for (const [text, type, lang] of local) {
  test(`${lang} scam flagged: ${type}`, () => {
    const r = D.analyze(text);
    assert.notEqual(r.verdict, "safe", JSON.stringify(r.signals.map((s) => s.id)));
    assert.equal(r.scamType, type);
    for (const s of r.signals) assert.ok(s[lang] && s[lang] !== s.en, `${s.id} has ${lang} reason`);
    assert.ok(r.advice.every((a) => a.kn && a.ta));
  });
}
for (const text of ["ನಿಮ್ಮ OTP 482913. ಇದನ್ನು ಯಾರಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ. -SBI", "உங்கள் OTP 482913. இதை யாரிடமும் பகிர வேண்டாம். -HDFC", "ಅಮ್ಮ, ಇವತ್ತು ಊಟಕ್ಕೆ ಬರ್ತೀನಿ", "அம்மா, இன்னைக்கு சாப்பிட வரேன்"]) {
  test("kn/ta genuine message stays safe: " + text.slice(0, 20), () => assert.equal(D.analyze(text).verdict, "safe"));
}
test("every rule has kn + ta reasons", () => { for (const r of D.RULES) assert.ok(r.kn && r.ta, r.id); });

// ---------- 2. Explainability spans ----------
test("signal spans point at the exact triggering words", () => {
  const texts = ["Dear Customer, your SBI YONO account will be blocked today. Update your PAN KYC immediately: http://sbi-kyc-update.xyz/login",
    "Pay processing fee to winner@ybl to claim KBC lottery prize", ...local.map((x) => x[0])];
  for (const t of texts) {
    const r = D.analyze(t);
    assert.ok(r.signals.length);
    for (const s of r.signals) { assert.ok(Array.isArray(s.span), s.id); assert.equal(t.slice(s.span[0], s.span[1]), s.match.length === 80 ? t.slice(s.span[0], s.span[0] + 80) : s.match, s.id); }
  }
});

// ---------- 3. UPI / phone extraction ----------
test("extractIds normalises phones and UPI IDs, skips emails and helplines", () => {
  const ids = D.extractIds("Call +91 98765 43210 or 09123456789, pay refund.desk@ybl, mail help@gmail.com, helpline 1930");
  const v = ids.map((x) => x.kind + ":" + x.value);
  assert.deepEqual(v.sort(), ["phone:9123456789", "phone:9876543210", "upi:refund.desk@ybl"].sort());
  assert.equal(D.normalizeId(" +91-98765-43210 ").value, "9876543210");
  assert.equal(D.normalizeId("Fraud@OKSBI").value, "fraud@oksbi");
  assert.equal(D.normalizeId("1930"), null);
  assert.equal(D.normalizeId("hello"), null);
  assert.equal(D.maskId({ kind: "phone", value: "9876543210" }), "98XXXXXX10");
});

// ---------- 4. Complaint summary ----------
test("complaint summary is pre-filled with suspects, link, score and the message", () => {
  const t = "Your SBI account will be blocked. Update KYC at http://sbi-kyc-update.xyz or call 9876543210, pay fee to kyc.help@ybl";
  const s = D.complaintSummary(t, D.analyze(t), { now: new Date("2026-11-30T05:00:00Z") });
  for (const want of ["CYBER FRAUD COMPLAINT SUMMARY", "+91 9876543210", "kyc.help@ybl", "sbi-kyc-update.xyz", "/100", "IST", t]) assert.ok(s.includes(want), want);
  assert.ok(!/Suspicious link\(s\):.*kyc\.help/.test(s), "UPI ID is not treated as a link");
});

// ---------- 3b. Hashed counters + /lookup (local file store) ----------
process.env.LOCAL_STORE_FILE = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "ss-up-")), "r.json");
delete process.env.TABLE_NAME;
const { handler } = require("../src/index.js");
const ev = (method, rawPath, body, qs) => ({ rawPath, requestContext: { http: { method } }, body: body ? JSON.stringify(body) : undefined, queryStringParameters: qs });

test("report with suspect IDs -> lookup counts, raw IDs never stored", async () => {
  let r = await handler(ev("GET", "/lookup", null, { id: "+91 98765 43210" }));
  assert.equal(r.statusCode, 200); assert.equal(JSON.parse(r.body).reports, 0);
  for (let i = 0; i < 2; i++) {
    r = await handler(ev("POST", "/reports", { type: "electricity", city: "Bengaluru", channel: "sms", score: 71, ids: ["9876543210", "bill.pay@ybl", "junk"] }));
    assert.equal(r.statusCode, 201); assert.equal(JSON.parse(r.body).ids.length, 2);
  }
  const l = JSON.parse((await handler(ev("GET", "/lookup", null, { id: "09876543210" }))).body);
  assert.equal(l.reports, 2); assert.equal(l.masked, "98XXXXXX10"); assert.equal(l.kind, "phone");
  const u = JSON.parse((await handler(ev("POST", "/lookup", { id: "BILL.PAY@ybl" }))).body);
  assert.equal(u.reports, 2);
  assert.equal((await handler(ev("GET", "/lookup", null, { id: "abc" }))).statusCode, 400);
  const dir = path.dirname(process.env.LOCAL_STORE_FILE);
  const disk = fs.readdirSync(dir).map((f) => fs.readFileSync(path.join(dir, f), "utf8")).join("\n");
  assert.ok(!disk.includes("9876543210") && !disk.includes("bill.pay"), "only hashes on disk");
});
test("/analyze returns extracted IDs with community report counts", async () => {
  const r = JSON.parse((await handler(ev("POST", "/analyze", { text: "Electricity will be cut tonight, call 9876543210 now" }))).body);
  assert.equal(r.ids[0].value, "9876543210");
  assert.equal(r.idReports[0].reports, 2);
});

// ---------- HTTPS static hosting through the Lambda (no CloudFront) ----------
test("serves the frontend from SITE_ORIGIN with correct types and SPA fallback", async () => {
  const http = require("http");
  const files = { "/index.html": ["text/html", "<title>ScamShield</title>"], "/app.js": ["text/javascript", "console.log(1)"] };
  const srv = http.createServer((q, s) => { const f = files[q.url]; if (!f) { s.writeHead(404); return s.end(); } s.writeHead(200, { "content-type": f[0] }); s.end(f[1]); });
  await new Promise((ok) => srv.listen(0, ok));
  process.env.SITE_ORIGIN = "http://127.0.0.1:" + srv.address().port;
  try {
    const root = await handler(ev("GET", "/"));
    assert.equal(root.statusCode, 200); assert.match(root.headers["content-type"], /text\/html/);
    assert.match(Buffer.from(root.body, "base64").toString(), /ScamShield/);
    const js = await handler(ev("GET", "/app.js")); assert.match(js.headers["content-type"], /javascript/);
    const spa = await handler(ev("GET", "/trends")); assert.equal(spa.statusCode, 200);
    assert.equal((await handler(ev("GET", "/missing.js"))).statusCode, 404);
    assert.equal((await handler(ev("GET", "/../etc/passwd"))).statusCode, 404);
    assert.equal(JSON.parse((await handler(ev("GET", "/health"))).body).ok, true); // API routes still win
  } finally { delete process.env.SITE_ORIGIN; srv.close(); }
});
