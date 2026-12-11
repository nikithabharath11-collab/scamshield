// Regression coverage for the QA scam cases, safe Indian messages, hybrid pass,
// de-obfuscation, spoofed bank domains, test mode and security headers.
const test = require("node:test");
const assert = require("node:assert");
const os = require("os");
const path = require("path");
const fs = require("fs");
const D = require("../src/detector.js");

const rank = { safe: 0, suspicious: 1, scam: 2 };
function expectScam(text, type, minScore) {
  const r = D.analyze(text);
  assert.ok(rank[r.verdict] >= rank.scam, `${r.verdict} ${r.score} signals=${r.signals.map((s) => s.id).join(",")}`);
  assert.ok(r.score >= minScore, "score " + r.score);
  assert.equal(r.scamType, type);
  assert.notEqual(r.verdict, "safe");
  assert.ok(r.advice.length > 2);
  for (const s of r.signals) {
    if (!s.span) continue;
    const slice = text.slice(s.span[0], s.span[1]);
    const shown = s.match && s.match.length === 80 ? text.slice(s.span[0], s.span[0] + 80) : s.match;
    assert.equal(slice.slice(0, 80), shown, s.id);
  }
  return r;
}

test("FASTag recharge + short link is a high-risk scam", () => {
  const r = expectScam("Your FASTag is deactivated. Recharge now to avoid penalty bit.ly/3xFtag", "fastag", 60);
  assert.ok(r.signals.some((s) => s.id === "fastag"));
  assert.ok(r.advice.some((a) => /FASTag/i.test(a.en)));
});

test("forwarding a 6-digit code is an OTP scam, not a refund", () => {
  const r = expectScam("I sent a 6 digit code to your phone by mistake, can you forward it?", "otp", 70);
  assert.ok(r.advice.some((a) => /OTP|verification-code|code/i.test(a.en)));
  assert.ok(!r.advice.some((a) => a.en.startsWith("You did not win")));
  assert.ok(!r.advice.some((a) => a.en.startsWith("A refund")));
});

test("HDFC caller asking for the code is OTP impersonation, not a lottery", () => {
  const r = expectScam("This is Rahul from HDFC. Tell me the code you receive", "otp", 70);
  assert.notEqual(r.scamType, "lottery");
  assert.notEqual(r.scamType, "refund");
});

test("lottery wording plus an OTP ask is still classified as OTP", () => {
  const r = expectScam("This is Rahul from HDFC. You have won a lucky draw. Tell me the code you receive", "otp", 70);
  assert.ok(!r.advice.some((a) => a.en.startsWith("You did not win")));
});

test("Hi Papa + new number + don't call + UPI is a family scam", () => {
  const r = expectScam("Hi Papa, this is my new number. Please send ₹15,000 to this UPI sonu@ybl and don't call my old number.", "family", 70);
  assert.ok(r.advice.some((a) => /new number/i.test(a.en)));
  const soft = expectScam("Hi Papa, this is my new number… send ₹15,000 to this UPI… don't call", "family", 60);
  assert.equal(soft.scamType, "family");
});

test("spoofed bank subdomain uses the real root domain and scores as a scam", () => {
  const r = expectScam("onlinesbi.sbi.secure-kyc.com", "phishing_link", 60);
  const trick = r.anatomy.tricks.find((t) => t.kind === "spoofed_domain");
  assert.ok(trick, "anatomy trick");
  assert.equal(trick.root, "secure-kyc.com");
  assert.match(trick.subdomain, /onlinesbi/);
  assert.equal(trick.brand, "sbi");
  assert.ok(r.signals.some((s) => s.id === "link_spoofed" && /spoofed brand subdomain/.test(s.en) && /untrusted root/.test(s.en)));
  const links = D.analyzeLinks("go to https://www.onlinesbi.sbi and not http://onlinesbi-secure.top/x");
  assert.equal(links[0].official, true);
  assert.equal(links[0].spoofBrand, null);
  assert.ok(links[1].flags.some((f) => f.startsWith("lookalike")));
  assert.equal(D.analyzeLinks("https://sbi.co.in/login https://www.hdfcbank.com/now") .every((l) => l.official), true);
});

test("spaced letters, leetspeak and a disguised URL are decoded and scored as a scam", () => {
  const text = "S B I account bl0cked. Update K Y C now h t t p s://onlinesbi.sbi.secure-kyc.com/login";
  const r = expectScam(text, "kyc", 60);
  const kinds = r.anatomy.tricks.map((t) => t.kind + ":" + t.decoded);
  assert.ok(kinds.some((k) => k.startsWith("spaced:SBI")), kinds.join(" | "));
  assert.ok(kinds.some((k) => k.startsWith("spaced:KYC")));
  assert.ok(kinds.some((k) => k.startsWith("spaced:https")));
  assert.ok(kinds.some((k) => k.startsWith("leet:blocked")));
  assert.ok(r.anatomy.decoded && /SBI account blocked/.test(r.anatomy.decoded));
  assert.equal(r.anatomy.revealed, true);
  const hidden = expectScam("Share the O\u200bTP you received", "otp", 60);
  assert.ok(hidden.anatomy.tricks.some((t) => t.kind === "zero-width"));
});

test("task jobs, guaranteed 300% returns and KBC-plus-fee clear the scam line", () => {
  expectScam("Part time job! Earn Rs 3000 daily by liking YouTube videos. Prepaid task bonus. Join telegram task group t.me/earnfast", "job", 60);
  expectScam("guaranteed 300% returns", "investment", 60);
  expectScam("Invest now: guaranteed 300% returns in our trading group. Limited slots.", "investment", 60);
  const kbc = expectScam("You won KBC lottery. Pay processing fee of Rs 999 to claim prize.", "lottery", 60);
  assert.ok(kbc.advice.some((a) => /did not win|processing fee/i.test(a.en)));
  expectScam("Congratulations! You have won Rs 25,00,000 in KBC lucky draw. Pay processing fee to winner@ybl to claim.", "lottery", 60);
});

test("KYC plus an OTP ask stays a KYC scam", () => {
  expectScam("Sir please share the OTP you received, it is for your KYC verification", "kyc", 60);
});

test("any red flag blocks a green verdict", () => {
  const r = D.analyze("please open bit.ly/3xFtag");
  assert.notEqual(r.verdict, "safe");
  assert.ok(r.signals.length > 0);
  assert.ok(r.score >= 25);
});

test("gray-zone scores run the local hybrid second pass", () => {
  const r = D.analyze("Your reward points expire tomorrow. Redeem them in the app when free.");
  assert.equal(r.verdict, "suspicious");
  assert.ok(r.score >= 20 && r.score <= 60);
  assert.equal(r.hybrid.triggered, true);
  assert.equal(r.hybrid.source, "local");
  assert.ok(r.hybrid.note);
  const loud = D.analyze("Your FASTag is deactivated. Recharge now to avoid penalty bit.ly/3xFtag");
  assert.equal(loud.hybrid.triggered, false);
});

const safe = [
  "123456 is your OTP for txn of Rs 499 at Amazon. Do not share it with anyone. -HDFC Bank",
  "482913 is your OTP for txn of Rs 499 at Amazon. Do not share it with anyone. -HDFC Bank",
  "Hi beta, dinner at 8? Mummy",
  "Your Amazon order has shipped. Track at https://www.amazon.in/orders",
  "Rs 1,200 credited to your a/c XX1234 on 28-Nov. Avl bal Rs 5,430. -SBI",
  "Dear Customer, INR 2,500.00 credited to A/c XX4321 on 11-Dec-26. Avl Bal INR 18,430.00. -HDFC Bank",
  "For your statement visit https://www.sbi.co.in or https://www.hdfcbank.com",
  "Kal college 9 baje hai, notes le aana",
  "ನಿಮ್ಮ OTP 482913. ಇದನ್ನು ಯಾರಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ. -SBI",
  "உங்கள் OTP 482913. இதை யாரிடமும் பகிர வேண்டாம். -HDFC",
  "ಅಮ್ಮ, ಇವತ್ತು ಊಟಕ್ಕೆ ಬರ್ತೀನಿ",
  "அம்மா, இன்னைக்கு சாப்பிட வரேன்",
];
for (const text of safe) {
  test("benign stays safe: " + text.slice(0, 42), () => {
    const r = D.analyze(text);
    assert.equal(r.verdict, "safe", JSON.stringify(r.signals.map((s) => s.id + ":" + s.match)));
    assert.equal(r.signals.length, 0);
    assert.equal(r.anatomy.revealed, false);
    assert.equal(r.hybrid.triggered, false);
  });
}

test("complaint summary lists 1930, cybercrime.gov.in and the extracted suspects", () => {
  const t = "Hi Papa, this is my new number. Send ₹15000 to sonu@ybl and don't call. http://onlinesbi.sbi.secure-kyc.com";
  const r = D.analyze(t);
  const s = D.complaintSummary(t, r, { now: new Date("2026-12-11T05:00:00Z"), channel: "WhatsApp" });
  for (const want of ["CYBER FRAUD COMPLAINT SUMMARY", "1930", "cybercrime.gov.in", "sonu@ybl", "secure-kyc.com", "WhatsApp", "IST"]) assert.ok(s.includes(want), want);
  assert.equal(r.scamType, "family");
});

process.env.LOCAL_STORE_FILE = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "ss-reg-")), "r.json");
delete process.env.TABLE_NAME;
delete process.env.ENABLE_BEDROCK;
delete process.env.SITE_ORIGIN;
const { handler } = require("../src/index.js");
const { SECURITY_HEADERS } = require("../src/headers.js");
const ev = (method, rawPath, body, extra) => Object.assign({
  rawPath, requestContext: { http: { method, sourceIp: "198.51.100.10" } },
  body: body ? JSON.stringify(body) : undefined, headers: {},
}, extra || {});

test("security headers, robots, sitemap, test mode and live-stat protections", async () => {
  const health = await handler(ev("GET", "/health"));
  assert.equal(health.statusCode, 200);
  assert.equal(health.headers["x-frame-options"], "DENY");
  assert.equal(health.headers["strict-transport-security"], SECURITY_HEADERS["strict-transport-security"]);
  assert.equal(health.headers["permissions-policy"], "camera=(self), microphone=(self), geolocation=()");
  assert.match(health.headers["content-security-policy"], /script-src 'self'/);
  assert.match(health.headers["content-security-policy"], /cdn\.jsdelivr\.net/);
  assert.match(health.headers["content-security-policy"], /unsafe-inline/);
  assert.equal(JSON.parse(health.body).engine, "rules-v2");

  const robots = await handler(ev("GET", "/robots.txt", null, { headers: { host: "scamshield.example", "x-forwarded-proto": "https" } }));
  assert.equal(robots.statusCode, 200);
  assert.match(robots.body, /User-agent: \*/);
  assert.match(robots.body, /Sitemap: https:\/\/scamshield\.example\/sitemap\.xml/);
  assert.equal(robots.headers["x-frame-options"], "DENY");
  const map = await handler(ev("GET", "/sitemap.xml", null, { headers: { host: "scamshield.example", "x-forwarded-proto": "https" } }));
  assert.match(map.body, /<loc>https:\/\/scamshield\.example\/<\/loc>/);
  assert.match(map.headers["content-type"], /xml/);

  const text = "Kal college 9 baje hai, notes le aana";
  const first = JSON.parse((await handler(ev("POST", "/analyze", { text }))).body);
  assert.equal(first.verdict, "safe");
  assert.equal(first.checkCounted, true);
  assert.equal(first.liveChecks, 1);
  const again = JSON.parse((await handler(ev("POST", "/analyze", { text }))).body);
  assert.equal(again.checkCounted, false);
  assert.equal(again.liveChecks, undefined);
  const tested = JSON.parse((await handler(ev("POST", "/analyze", { text: "Your FASTag is deactivated. Recharge now to avoid penalty bit.ly/3xFtag", test: true }, { headers: { "x-test-mode": "1" } }))).body);
  assert.equal(tested.verdict, "scam");
  assert.equal(tested.testMode, true);
  assert.equal(tested.checkCounted, false);
  const headerOnly = JSON.parse((await handler(ev("POST", "/analyze", { text: "guaranteed 300% returns" }, { headers: { "X-Test-Mode": "true" } }))).body);
  assert.equal(headerOnly.testMode, true);
  assert.equal(headerOnly.checkCounted, false);

  const statsBefore = JSON.parse((await handler(ev("GET", "/stats"))).body);
  assert.equal(statsBefore.checks, 1);
  const testReport = JSON.parse((await handler(ev("POST", "/reports", { type: "fastag", city: "Pune", channel: "sms", score: 90, test: true }))).body);
  assert.equal(testReport.stored, false);
  assert.equal(testReport.test, true);
  const kept = JSON.parse((await handler(ev("POST", "/reports", { type: "job", city: "Jaipur", channel: "whatsapp", score: 80 }))).body);
  assert.equal(kept.stored, true);
  const dup = JSON.parse((await handler(ev("POST", "/reports", { type: "job", city: "Jaipur", channel: "whatsapp", score: 81 }))).body);
  assert.equal(dup.deduped, true);
  const statsAfter = JSON.parse((await handler(ev("GET", "/stats"))).body);
  assert.equal(statsAfter.real, statsBefore.real + 1);
  assert.equal(statsAfter.checks, 1);

  let limited = 0;
  for (let i = 0; i < 21; i++) {
    const res = await handler(ev("POST", "/reports", { type: "other", city: "Flood" + i, channel: "sms", score: 30 }, { requestContext: { http: { method: "POST", sourceIp: "203.0.113.9" } } }));
    if (res.statusCode === 429) limited++;
  }
  assert.equal(limited, 1);
});
