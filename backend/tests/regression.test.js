// Regression cases from QA: FASTag, OTP forwarding, bank-caller OTP, family impersonation,
// spoofed bank subdomains, obfuscation, task jobs, guaranteed returns, KBC + fee,
// de-obfuscation, security headers, test-mode stats, and legitimate Indian messages.
const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { execFileSync } = require("child_process");
const D = require("../src/detector.js");

const scams = [
  ["Your FASTag is deactivated. Recharge now to avoid penalty bit.ly/3xFtag", "fastag"],
  ["Pending challan of Rs 500. Pay now bit.ly/challan", "fastag"],
  ["Toll penalty pending. Pay within 2 hours http://toll-pay.xyz", "fastag"],
  ["I sent a 6 digit code to your phone by mistake, can you forward it?", "otp"],
  ["This is Rahul from HDFC… tell me the code you receive", "otp"],
  ["This is Rahul from HDFC. Congratulations you are the winner of our lucky draw. Tell me the code you receive", "otp"],
  ["Hi Papa, this is my new number… send ₹15,000 to this UPI rahul@ybl now, don't call", "family"],
  ["Hi Papa, this is my new number. Please send Rs 15000 to rahul@ybl. Don’t call.", "family"],
  ["onlinesbi.sbi.secure-kyc.com", "phishing_link"],
  ["Open http://onlinesbi.sbi.secure-kyc.com/verify now", "phishing_link"],
  ["S B I account bl0cked. Update K Y C at h t t p s://secure-kyc.com", "kyc"],
  ["Part time job! Earn Rs 3000 daily by liking YouTube videos. Join telegram task group", "job"],
  ["Invest now, guaranteed 300% returns in one month", "investment"],
  ["Congratulations! You won KBC lottery. Pay processing fee of Rs 999 to claim your prize.", "lottery"],
];
for (const [text, type] of scams) {
  test("scores as scam: " + text.slice(0, 52), () => {
    const r = D.analyze(text);
    assert.equal(r.verdict, "scam", r.score + " " + r.signals.map((s) => s.id + ":" + s.weight).join(","));
    assert.ok(r.score >= 60, String(r.score));
    assert.equal(r.scamType, type);
    assert.notEqual(r.scamType, "refund");
    if (type === "otp") assert.ok(r.scamType !== "lottery" && r.scamType !== "refund");
    const advice = r.advice.map((a) => a.en).join(" ");
    if (type === "otp") assert.match(advice, /OTP|6-digit code/i);
    if (type === "fastag") assert.match(advice, /FASTag|challan|toll/i);
    if (type === "family") assert.match(advice, /old number/i);
    if (type === "lottery") assert.match(advice, /prize|fee/i);
    if (type === "job") assert.match(advice, /deposit|task job/i);
    if (type === "investment") assert.match(advice, /SEBI|sure profit/i);
    for (const s of r.signals) {
      assert.ok(Array.isArray(s.span) && s.span[1] > s.span[0], s.id);
      const slice = text.slice(s.span[0], s.span[1]);
      if (s.match.length === 80) assert.equal(text.slice(s.span[0], s.span[0] + 80), s.match, s.id);
      else assert.equal(slice, s.match, s.id);
    }
  });
}

const safe = [
  "123456 is your OTP for txn of Rs 499 at Amazon. Do not share it with anyone. -HDFC Bank",
  "OTP 482913. Do not share it with anyone. -SBI",
  "Hi beta, dinner at 8? Mummy",
  "Hi Papa, dinner at 8?",
  "Kal college 9 baje hai, notes le aana",
  "Rs 1,200 credited to your a/c XX1234 on 28-Nov. Avl bal Rs 5,430. -SBI",
  "Your Amazon order has shipped. Track at https://www.amazon.in/orders",
  "Dear Customer, visit https://www.onlinesbi.sbi to view your account.",
  "Check the balance at https://www.sbi.co.in and https://www.hdfcbank.com",
  "Dear customer, FASTag balance is low. Recharge using the official app https://fastag.ihmcl.com -IHMCL",
];
for (const text of safe) {
  test("stays safe: " + text.slice(0, 52), () => {
    const r = D.analyze(text);
    assert.equal(r.verdict, "safe", JSON.stringify(r.signals.map((s) => s.id)));
    assert.equal(r.signals.length, 0);
    assert.equal(r.grayZone, false);
    assert.equal(r.secondPass.ran, false);
  });
}

test("any red flag is at least suspicious, never looks safe", () => {
  const r = D.analyze("see the photos here https://bit.ly/abcXYZ");
  assert.notEqual(r.verdict, "safe");
  assert.ok(r.score >= 25);
  assert.ok(r.signals.some((s) => s.id === "link_shortener"));
});

test("de-obfuscation decodes spaced letters, leetspeak and spaced https", () => {
  const text = "S B I account bl0cked. Update K Y C at h t t p s://secure-kyc.com";
  const r = D.analyze(text);
  const decoded = r.anatomy.tricks.map((t) => t.decoded);
  assert.ok(decoded.includes("SBI") && decoded.includes("blocked") && decoded.includes("KYC") && decoded.includes("https"));
  assert.match(r.anatomy.decodedText, /SBI account blocked\. Update KYC at https:\/\/secure-kyc\.com/);
  assert.equal(r.verdict, "scam");
  assert.equal(r.secondPass.ran, false);
  const summary = D.complaintSummary(text, r, { now: new Date("2026-12-11T05:00:00Z") });
  assert.match(summary, /1930/);
  assert.match(summary, /cybercrime\.gov\.in/);
  assert.match(summary, /De-obfuscated reading:/);
  assert.match(summary, /CYBER FRAUD COMPLAINT SUMMARY/);
});

test("zero-width characters do not hide an OTP request", () => {
  const r = D.analyze("please share the OT\u200BP you received");
  assert.equal(r.verdict, "scam");
  assert.equal(r.scamType, "otp");
  assert.ok(r.anatomy.tricks.some((t) => t.kind === "zero-width"));
});

test("spoofed bank subdomain is the real root, not the brand prefix", () => {
  const r = D.analyze("login at onlinesbi.sbi.secure-kyc.com");
  assert.equal(r.verdict, "scam");
  assert.equal(r.anatomy.domains[0].brand, "sbi");
  assert.equal(r.anatomy.domains[0].root, "secure-kyc.com");
  assert.equal(r.anatomy.domains[0].subdomain, "onlinesbi.sbi");
  const summary = D.complaintSummary("login at onlinesbi.sbi.secure-kyc.com", r, { now: new Date("2026-12-11T05:00:00Z") });
  assert.match(summary, /secure-kyc\.com/);
  assert.match(summary, /Spoofed domain/);
  for (const u of ["https://www.onlinesbi.sbi/login", "https://online.sbi.co.in", "https://www.sbi.co.in", "https://www.hdfcbank.com/netbanking"]) {
    const link = D.analyzeLinks(u)[0];
    assert.equal(link.official, true, u);
    assert.ok(!link.flags.some((f) => f.startsWith("spoof") || f.startsWith("lookalike")), u + " " + link.flags.join(","));
  }
});

test("gray-zone second pass runs only for ambiguous scores", () => {
  const gray = D.analyze("Pay the registration fee now: bit.ly/fee123");
  assert.equal(gray.secondPass.ran, true);
  assert.equal(gray.secondPass.source, "local");
  assert.ok(gray.secondPass.intents.includes("payment") && gray.secondPass.intents.includes("link"));
  assert.equal(gray.verdict, "scam");
  assert.equal(gray.grayZone, false);
  const clear = D.analyze("This is CBI officer. A parcel with drugs in your name is seized. Money laundering case registered against you. Stay on video call, you are under digital arrest.");
  assert.equal(clear.verdict, "scam");
  assert.equal(clear.secondPass.ran, false);
  assert.equal(clear.grayZone, false);
});

test("bedrock merge cannot mark a flagged message safe or relabel an OTP scam", () => {
  const otp = D.analyze("I sent a 6 digit code to your phone by mistake, can you forward it?");
  const kept = D.mergeGrayZone(otp, { verdict: "safe", scamType: "lottery", reason: "looks fine" });
  assert.equal(kept.verdict, "scam");
  assert.equal(kept.scamType, "otp");
  const gray = { verdict: "suspicious", score: 40, scamType: "other", signals: [{ id: "advance_fee", type: null, weight: 25, en: "fee" }], advice: [], secondPass: { ran: true, intents: ["payment"] }, grayZone: true };
  const up = D.mergeGrayZone(gray, { verdict: "scam", scamType: "phishing_link", reason: "payment demand" });
  assert.equal(up.verdict, "scam");
  assert.ok(up.score >= 60);
  assert.equal(up.secondPass.source, "bedrock");
  assert.equal(up.grayZone, false);
  assert.equal(D.mergeGrayZone(gray, null), gray);
  assert.equal(D.parseModelVerdict('note {"verdict":"suspicious","scamType":"otp","reason":"code"}').scamType, "otp");
  assert.equal(D.parseModelVerdict("no json here"), null);
});

test("safe screen hides the trigger-words heading; family view has an h1", () => {
  const app = fs.readFileSync(path.join(__dirname, "../../frontend/app.js"), "utf8");
  assert.match(app, /r\.verdict !== "safe" && state\.analyzed && r\.signals\.some\(\(s\) => s\.span\)/);
  assert.match(app, /<h1 class="page-title">👨‍👩‍👧/);
  assert.match(app, /anatomyBlock\(r\)/);
  const html = fs.readFileSync(path.join(__dirname, "../../frontend/index.html"), "utf8");
  assert.match(html, /property="og:title"/);
  assert.match(html, /property="og:description"/);
  assert.match(html, /property="og:type" content="website"/);
  assert.match(html, /rel="canonical"/);
});

process.env.LOCAL_STORE_FILE = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "ss-reg-")), "r.json");
delete process.env.TABLE_NAME;
delete process.env.ENABLE_BEDROCK;
delete process.env.SITE_ORIGIN;
const { handler } = require("../src/index.js");
const ev = (method, rawPath, body, headers, ip) => ({
  rawPath, headers: headers || {},
  requestContext: { http: { method, sourceIp: ip || "10.2.2.2" } },
  body: body ? JSON.stringify(body) : undefined,
});

test("security headers on API JSON", async () => {
  const res = await handler(ev("GET", "/health"));
  const h = Object.fromEntries(Object.entries(res.headers).map(([k, v]) => [k.toLowerCase(), v]));
  assert.equal(h["x-frame-options"], "DENY");
  assert.equal(h["strict-transport-security"], "max-age=63072000; includeSubDomains");
  assert.equal(h["permissions-policy"], "camera=(self), microphone=(self), geolocation=()");
  assert.equal(h["x-content-type-options"], "nosniff");
  assert.equal(h["referrer-policy"], "strict-origin-when-cross-origin");
  assert.match(h["content-security-policy"], /default-src 'none'/);
  assert.match(h["content-security-policy"], /frame-ancestors 'none'/);
});

test("security headers on served HTML keep OCR, camera and microphone", async () => {
  const http = require("http");
  const files = { "/index.html": ["text/html; charset=utf-8", "<title>ScamShield</title><script src=\"app.js\"></script>"] };
  const srv = http.createServer((q, s) => {
    const f = files[q.url];
    if (!f) { s.writeHead(404); return s.end(); }
    s.writeHead(200, { "content-type": f[0] }); s.end(f[1]);
  });
  await new Promise((ok) => srv.listen(0, ok));
  process.env.SITE_ORIGIN = "http://127.0.0.1:" + srv.address().port;
  try {
    const root = await handler(ev("GET", "/"));
    const h = Object.fromEntries(Object.entries(root.headers).map(([k, v]) => [k.toLowerCase(), v]));
    assert.match(h["content-type"], /text\/html/);
    assert.equal(h["x-frame-options"], "DENY");
    assert.equal(h["strict-transport-security"], "max-age=63072000; includeSubDomains");
    assert.equal(h["permissions-policy"], "camera=(self), microphone=(self), geolocation=()");
    assert.match(h["content-security-policy"], /script-src 'self' https:\/\/cdn\.jsdelivr\.net 'wasm-unsafe-eval'/);
    assert.match(h["content-security-policy"], /worker-src 'self' blob:/);
    assert.match(h["content-security-policy"], /img-src 'self' data: blob:/);
    assert.doesNotMatch(h["permissions-policy"], /camera=\(\)/);
    assert.doesNotMatch(h["permissions-policy"], /microphone=\(\)/);
  } finally { delete process.env.SITE_ORIGIN; srv.close(); }
});

test("robots.txt and sitemap.xml routes", async () => {
  const headers = { host: "scamshield.example", "x-forwarded-proto": "https" };
  const robots = await handler(ev("GET", "/robots.txt", null, headers));
  assert.equal(robots.statusCode, 200);
  assert.match(robots.headers["content-type"], /text\/plain/);
  assert.match(robots.body, /User-agent: \*/);
  assert.match(robots.body, /Allow: \//);
  assert.match(robots.body, /Sitemap: https:\/\/scamshield\.example\/sitemap\.xml/);
  assert.equal(robots.headers["x-frame-options"], "DENY");
  const map = await handler(ev("GET", "/sitemap.xml", null, headers));
  assert.equal(map.statusCode, 200);
  assert.match(map.headers["content-type"], /xml/);
  assert.match(map.body, /<loc>https:\/\/scamshield\.example\/<\/loc>/);
});

test("test mode and repeat checks do not inflate live stats", async () => {
  const text = "Your FASTag is deactivated. Recharge now to avoid penalty bit.ly/reg-uniq-1";
  const before = JSON.parse((await handler(ev("GET", "/stats"))).body).checks;
  const hidden = JSON.parse((await handler(ev("POST", "/analyze", { text, test: true }, { "x-test-mode": "1" }))).body);
  assert.equal(hidden.verdict, "scam");
  assert.equal(hidden.counted, false);
  assert.equal(hidden.test, true);
  const first = JSON.parse((await handler(ev("POST", "/analyze", { text }))).body);
  assert.equal(first.counted, true);
  const second = JSON.parse((await handler(ev("POST", "/analyze", { text }))).body);
  assert.equal(second.counted, false);
  assert.equal(second.verdict, "scam");
  const after = JSON.parse((await handler(ev("GET", "/stats"))).body).checks;
  assert.ok(after >= before + 1, "distinct check was recorded");
  const rep = await handler(ev("POST", "/reports", { type: "fastag", city: "TestvilleQA", channel: "sms", score: 90, test: true }, { "x-test-mode": "1" }));
  assert.equal(rep.statusCode, 200);
  assert.equal(JSON.parse(rep.body).stored, false);
  const stats = JSON.parse((await handler(ev("GET", "/stats"))).body);
  assert.ok(!(stats.byCity || []).some((c) => c.city === "TestvilleQA"));
  const headerOnly = JSON.parse((await handler(ev("POST", "/analyze", { text: "please forward the 6 digit code I sent by mistake to your phone" }, { "x-test-mode": "true" }))).body);
  assert.equal(headerOnly.test, true);
  assert.equal(headerOnly.counted, false);
  assert.equal(headerOnly.scamType, "otp");
});

test("rate limit stops repeat counting but still returns the verdict", async () => {
  const ip = "10.9.8.7";
  let last;
  for (let i = 0; i < 31; i++) {
    last = JSON.parse((await handler(ev("POST", "/analyze", { text: "please share the OTP number " + i + " right now" }, {}, ip))).body);
    if (i === 0) assert.equal(last.counted, true);
    assert.equal(last.verdict, "scam");
  }
  assert.equal(last.counted, false);
});

test("infra template carries the same security headers", () => {
  const y = fs.readFileSync(path.join(__dirname, "../../infra/template.yaml"), "utf8");
  assert.match(y, /FrameOption:\s*DENY/);
  assert.match(y, /AccessControlMaxAgeSec:\s*63072000/);
  assert.match(y, /IncludeSubdomains:\s*true/);
  assert.match(y, /ReferrerPolicy:\s*strict-origin-when-cross-origin/);
  assert.match(y, /ContentTypeOptions:/);
  assert.match(y, /camera=\(self\), microphone=\(self\), geolocation=\(\)/);
  assert.match(y, /wasm-unsafe-eval/);
  assert.match(y, /x-test-mode/);
  execFileSync("python3", ["-c", `
import yaml, sys
class L(yaml.SafeLoader):
    pass
def unk(loader, suffix, node):
    if isinstance(node, yaml.ScalarNode): return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode): return loader.construct_sequence(node)
    return loader.construct_mapping(node)
L.add_multi_constructor("!", unk)
yaml.load(open("infra/template.yaml"), Loader=L)
print("ok")
`], { cwd: path.join(__dirname, "../.."), stdio: "pipe" });
});
