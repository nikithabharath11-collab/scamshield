// Regression suite for the scam cases found in QA, plus safe Indian messages,
// de-obfuscation, spoofed domains, UPI pay links, security headers and the stats guard.
const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");

process.env.LOCAL_STORE_FILE = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "ss-reg-")), "r.json");
delete process.env.TABLE_NAME;
delete process.env.ENABLE_BEDROCK;
delete process.env.SITE_ORIGIN;

const D = require("../src/detector.js");
const { handler, mergeBedrock, securityHeaders } = require("../src/index.js");

const rank = { safe: 0, suspicious: 1, scam: 2 };
function check(text, opts) {
  const r = D.analyze(text);
  if (opts.verdict) assert.equal(r.verdict, opts.verdict, text.slice(0, 70) + " → " + r.verdict + " " + r.score + " " + r.signals.map((s) => s.id).join(","));
  if (opts.min) assert.ok(rank[r.verdict] >= rank[opts.min], text.slice(0, 70) + " " + r.verdict + " < " + opts.min);
  if (opts.type) assert.equal(r.scamType, opts.type, text.slice(0, 70) + " type " + r.scamType);
  if (opts.notType) assert.notEqual(r.scamType, opts.notType);
  if (opts.minScore) assert.ok(r.score >= opts.minScore, "score " + r.score);
  if (opts.maxScore) assert.ok(r.score <= opts.maxScore, "score " + r.score);
  return r;
}

test("FASTag penalty plus a short link is a scam, not Looks safe", () => {
  const r = check("Your FASTag is deactivated. Recharge now to avoid penalty bit.ly/3xFtag", { verdict: "scam", type: "fastag", minScore: 70 });
  assert.ok(r.signals.some((s) => s.id === "fastag"));
  assert.ok(r.signals.some((s) => s.id === "link_shortener"));
  assert.ok(r.advice.some((a) => /FASTag|NHAI/i.test(a.en)));
});

test("any red flag keeps the verdict off Looks safe", () => {
  const r = check("see this link https://bit.ly/3xFtag", { verdict: "suspicious", minScore: 25, maxScore: 59 });
  assert.notEqual(r.verdict, "safe");
  assert.ok(r.signals.length > 0);
});

test("forwarding a 6-digit code is an OTP scam, not a refund", () => {
  const r = check("I sent a 6 digit code to your phone by mistake, can you forward it?", { verdict: "scam", type: "otp", minScore: 85, notType: "refund" });
  assert.ok(!r.signals.some((s) => s.id === "refund" || s.id === "lottery_prize"));
  assert.ok(r.advice.some((a) => /OTP|code/i.test(a.en)));
  assert.ok(!r.advice.some((a) => /processing fee|KBC/i.test(a.en)));
});

test("bank caller asking for the code you receive is OTP theft, not a lottery", () => {
  const r = check("This is Rahul from HDFC. Tell me the code you receive", { verdict: "scam", type: "otp", minScore: 85, notType: "lottery" });
  assert.ok(!r.signals.some((s) => s.id === "lottery_prize"));
});

test("Hinglish OTP btao is an OTP scam", () => {
  check("bhai OTP btao jaldi", { verdict: "scam", type: "otp", minScore: 85 });
});

test("Hi Papa new number plus don't call plus UPI is a family scam", () => {
  check("Hi Papa, this is my new number. Please send ₹15,000 to this UPI and don't call.", { verdict: "scam", type: "family", minScore: 80 });
  check("naya number hai, call mat karna, 15000 bhejo upi pe", { verdict: "scam", type: "family", minScore: 80 });
});

test("spoofed bank subdomain is scored from the real root domain", () => {
  const r = check("Update KYC at onlinesbi.sbi.secure-kyc.com", { verdict: "scam", minScore: 80 });
  assert.equal(r.scamType, "kyc");
  const link = r.links.find((l) => l.host === "onlinesbi.sbi.secure-kyc.com");
  assert.ok(link);
  assert.equal(link.official, false);
  assert.equal(link.root, "secure-kyc.com");
  assert.equal(link.spoofedBrand, "sbi");
  assert.ok(link.flags.some((f) => f === "spoofed:sbi"));
  assert.equal(r.anatomy.domains[0].root, "secure-kyc.com");
  assert.ok(r.anatomy.domains[0].brand === "sbi");
});

test("official sbi.co.in, onlinesbi.sbi and hdfcbank.com are not spoofed", () => {
  for (const text of [
    "Your SBI account statement is ready. View at https://www.onlinesbi.sbi/",
    "HDFC Bank: your e-statement is ready at https://www.hdfcbank.com",
    "SBI: balance alert. Details on https://sbi.co.in",
  ]) {
    const r = check(text, { verdict: "safe" });
    assert.ok(r.links.every((l) => l.official), text);
    assert.equal(r.anatomy.domains.length, 0);
  }
});

test("spaced letters, leetspeak and spaced URLs are decoded before scoring", () => {
  const r = check("S B I YONO a/c will be bl0cked. Update K Y C now", { verdict: "scam", type: "kyc", minScore: 70 });
  const kinds = r.anatomy.tricks.map((t) => t.kind + ":" + t.decoded);
  assert.ok(kinds.includes("spaced_letters:SBI"), kinds.join(","));
  assert.ok(kinds.includes("spaced_letters:KYC"), kinds.join(","));
  assert.ok(kinds.includes("leet:blocked"), kinds.join(","));
  const url = check("h t t p s://sbi-kyc-update.xyz/login your account is blocked", { verdict: "scam", minScore: 70 });
  assert.ok(url.anatomy.tricks.some((t) => t.kind === "spaced_url" && t.decoded === "https://"));
});

test("zero-width characters do not hide a KYC block", () => {
  const r = check("Your SBI account will be blo\u200bcked. Update KYC", { verdict: "scam", type: "kyc" });
  assert.ok(r.anatomy.tricks.some((t) => t.kind === "zero_width"));
});

test("task jobs, guaranteed 300% returns, and KBC plus a fee score as scams", () => {
  check("Part time job! Earn Rs 3000 daily by liking YouTube videos. Prepaid task bonus. Join telegram task group t.me/earnfast", { verdict: "scam", type: "job", minScore: 65 });
  check("guaranteed 300% returns in one week", { verdict: "scam", type: "investment", minScore: 70 });
  const kbc = check("Congratulations! You have won Rs 25,00,000 in KBC lucky draw. Pay processing fee to winner@ybl to claim.", { verdict: "scam", type: "lottery", minScore: 70 });
  assert.ok(kbc.advice.some((a) => /prize|fee|KBC/i.test(a.en)));
});

test("Hinglish KYC and account-block threats are KYC scams", () => {
  check("Aapka KYC band ho jayega, abhi update karo", { verdict: "scam", type: "kyc" });
  check("account block ho gaya hai", { verdict: "scam", type: "kyc" });
});

test("digital arrest, TRAI disconnect and FedEx customs fee have matching advice", () => {
  const arrest = check("You are under digital arrest. Stay on the video call and transfer the money to the safe account.", { verdict: "scam", type: "digital_arrest", minScore: 70 });
  assert.ok(/TRAI|1930|video call/i.test(arrest.advice.map((a) => a.en).join(" ")));
  check("TRAI will disconnect your mobile number today. Call 9876543210 immediately.", { verdict: "scam", type: "digital_arrest" });
  const fedex = check("FedEx: your parcel is held at customs. Pay the clearance fee at bit.ly/fx99", { verdict: "scam", type: "parcel", minScore: 70 });
  assert.ok(/FedEx|courier|customs/i.test(fedex.advice.map((a) => a.en).join(" ")));
});

test("UPI pay links are dissected and high-risk notes are scams", () => {
  const bad = check("upi://pay?pa=rahul@okaxis&pn=SBI%20Refund&am=15000&tn=refund%20cashback", { verdict: "scam", type: "upi", minScore: 80 });
  assert.equal(bad.upi[0].pa, "rahul@okaxis");
  assert.equal(bad.upi[0].pn, "SBI Refund");
  assert.equal(bad.upi[0].am, "15000");
  assert.match(bad.upi[0].tn, /refund/i);
  assert.ok(bad.upi[0].flags.includes("suspicious_note"));
  assert.ok(bad.upi[0].flags.includes("brand_mismatch"));
  assert.ok(bad.upi[0].flags.includes("large_amount"));
  assert.ok(bad.advice.some((a) => /PIN/i.test(a.en)));
  const tea = check("upi://pay?pa=chai.stall@okicici&pn=Tea%20Stall&am=20&tn=tea", { verdict: "safe" });
  assert.equal(tea.upi[0].pa, "chai.stall@okicici");
  assert.equal(tea.upi[0].pn, "Tea Stall");
  assert.equal(tea.upi[0].am, "20");
  assert.deepEqual(tea.upi[0].flags, []);
  assert.equal(tea.signals.length, 0);
});

test("a personal UPI pay request is caught, a normal family text is not", () => {
  check("paise bhejo is UPI pe rahul@ybl", { min: "suspicious", type: "upi" });
  for (const text of [
    "123456 is your OTP for txn of Rs 499 at Amazon. Do not share it with anyone. -HDFC Bank",
    "482913 is your OTP for txn of Rs 499 at Amazon. Do not share it with anyone. -HDFC Bank",
    "Hi beta, dinner at 8? Mummy",
    "Your Amazon order has shipped. Track at https://www.amazon.in/orders",
    "Rs 1,200 credited to your a/c XX1234 on 28-Nov. Avl bal Rs 5,430. -SBI",
    "Kal college 9 baje hai, notes le aana",
  ]) {
    const r = check(text, { verdict: "safe" });
    assert.equal(r.signals.length, 0, text);
    assert.equal(r.secondPass.applied, false);
    assert.equal(r.anatomy.tricks.length, 0);
  }
});

test("gray-zone second pass runs only between 20 and 60", () => {
  const gray = check("Last warning today only", { verdict: "suspicious" });
  assert.equal(gray.secondPass.applied, true);
  assert.ok(gray.score >= 20 && gray.score <= 60);
  const clear = D.analyze("Your FASTag is deactivated. Recharge now to avoid penalty bit.ly/3xFtag");
  assert.equal(clear.secondPass.applied, false);
  assert.equal(clear.secondPass.reason, "clear_high");
  const safe = D.analyze("Hi beta, dinner at 8? Mummy");
  assert.equal(safe.secondPass.applied, false);
});

test("Bedrock merge cannot turn a flagged message into Looks safe and skips clear scores", () => {
  const base = { score: 40, verdict: "suspicious", signals: [{ id: "urgency", weight: 15 }], secondPass: { applied: true, from: 40, to: 40 } };
  const up = mergeBedrock(base, { risk: 95, note: "payment pressure" });
  assert.ok(up.score > 40);
  assert.notEqual(up.verdict, "safe");
  assert.equal(up.secondPass.bedrock, true);
  const down = mergeBedrock(base, { risk: 0, note: "benign" });
  assert.notEqual(down.verdict, "safe");
  assert.ok(down.score >= 25);
  const clear = mergeBedrock({ ...base, score: 90, verdict: "scam" }, { risk: 5 });
  assert.equal(clear.score, 90);
  assert.equal(clear.verdict, "scam");
});

test("complaint summary is ready for 1930 and cybercrime.gov.in", () => {
  const text = "Your FASTag is deactivated. Pay at bit.ly/3xFtag or UPI scam.pay@ybl call 9876543210";
  const r = D.analyze(text);
  const s = D.complaintSummary(text, r, { now: new Date("2026-12-11T05:00:00Z"), channel: "SMS" });
  for (const want of ["1930", "cybercrime.gov.in", "FASTag", "+91 9876543210", "scam.pay@ybl", "bit.ly", "IST"]) assert.ok(s.includes(want), want);
});

function ev(method, rawPath, body, extra) {
  return {
    rawPath,
    requestContext: { http: { method, sourceIp: (extra && extra.ip) || "198.51.100.10" } },
    headers: extra && extra.headers,
    body: body ? JSON.stringify(body) : undefined,
    queryStringParameters: extra && extra.qs,
  };
}

test("security headers are present on API responses", async () => {
  const r = await handler(ev("GET", "/health"));
  const h = r.headers;
  assert.equal(h["x-frame-options"], "DENY");
  assert.equal(h["strict-transport-security"], "max-age=63072000; includeSubDomains");
  assert.equal(h["permissions-policy"], "camera=(self), microphone=(self), geolocation=()");
  assert.equal(h["x-content-type-options"], "nosniff");
  assert.equal(h["referrer-policy"], "strict-origin-when-cross-origin");
  assert.match(h["content-security-policy"], /default-src 'self'/);
  assert.match(h["content-security-policy"], /script-src 'self' https:\/\/cdn\.jsdelivr\.net 'wasm-unsafe-eval'/);
  assert.match(h["content-security-policy"], /style-src 'self' 'unsafe-inline'/);
  assert.match(h["content-security-policy"], /img-src 'self' data: blob:/);
  assert.match(h["content-security-policy"], /worker-src 'self' blob:/);
  const local = securityHeaders(false);
  assert.equal(local["strict-transport-security"], undefined);
});

test("robots.txt and sitemap.xml are real routes", async () => {
  const robots = await handler(ev("GET", "/robots.txt", null, { headers: { host: "scamshield.example", "x-forwarded-proto": "https" } }));
  assert.equal(robots.statusCode, 200);
  assert.match(robots.headers["content-type"], /text\/plain/);
  assert.match(robots.body, /User-agent: \*/);
  assert.match(robots.body, /Sitemap: https:\/\/scamshield\.example\/sitemap\.xml/);
  const map = await handler(ev("GET", "/sitemap.xml", null, { headers: { host: "scamshield.example", "x-forwarded-proto": "https" } }));
  assert.equal(map.statusCode, 200);
  assert.match(map.headers["content-type"], /xml/);
  assert.match(map.body, /<loc>https:\/\/scamshield\.example\/<\/loc>/);
});

test("test mode and a repeated idempotency key do not inflate live stats", async () => {
  const real = async () => JSON.parse((await handler(ev("GET", "/stats"))).body).real;
  const before = await real();
  const scam = "Your FASTag is deactivated. Recharge now to avoid penalty bit.ly/3xFtag";
  const analyzed = JSON.parse((await handler(ev("POST", "/analyze", { text: scam, test: true }))).body);
  assert.equal(analyzed.test, true);
  assert.equal(analyzed.verdict, "scam");
  const viaHeader = JSON.parse((await handler(ev("POST", "/analyze", { text: scam }, { headers: { "x-test-mode": "true" } }))).body);
  assert.equal(viaHeader.test, true);
  const dropped = await handler(ev("POST", "/reports", { type: "fastag", city: "Pune", channel: "sms", score: 90, test: true }));
  assert.equal(dropped.statusCode, 200);
  assert.equal(JSON.parse(dropped.body).stored, false);
  assert.equal(await real(), before);
  const headers = { "x-idempotency-key": "demo-click-1" };
  const first = await handler(ev("POST", "/reports", { type: "fastag", city: "Pune", channel: "sms", score: 90, clientReportId: "demo-click-1" }, { headers, ip: "203.0.113.20" }));
  const second = await handler(ev("POST", "/reports", { type: "fastag", city: "Pune", channel: "sms", score: 90, clientReportId: "demo-click-1" }, { headers, ip: "203.0.113.20" }));
  assert.equal(first.statusCode, 201);
  assert.equal(second.statusCode, 201);
  assert.equal(JSON.parse(first.body).id, JSON.parse(second.body).id);
  const after = await real();
  assert.equal(after, before + 1);
});

test("page, infra and UI wiring include the safety and accessibility fixes", () => {
  const html = fs.readFileSync(path.join(__dirname, "../../frontend/index.html"), "utf8");
  assert.match(html, /property="og:title"/);
  assert.match(html, /property="og:description"/);
  assert.match(html, /property="og:type"/);
  assert.match(html, /rel="canonical"/);
  assert.match(html, /id="testBtn"/);
  const app = fs.readFileSync(path.join(__dirname, "../../frontend/app.js"), "utf8");
  assert.match(app, /r\.verdict !== "safe" && state\.analyzed && r\.signals\.some/);
  assert.match(app, /<h1 class="page-title">\$\{esc\(t\("familyTitle"\)\)\}<\/h1>/);
  assert.match(app, /anatomyBlock/);
  assert.match(app, /complaintSummary/);
  assert.match(app, /BarcodeDetector/);
  assert.match(app, /Qr\.decodeFile/);
  assert.match(app, /video: true/);
  assert.match(html, /src="qr\.js"/);
  const qrjs = fs.readFileSync(path.join(__dirname, "../../frontend/qr.js"), "utf8");
  assert.match(qrjs, /https:\/\/cdn\.jsdelivr\.net\/npm\/jsqr@1\.4\.0\/dist\/jsQR\.min\.js/);
  const ocr = fs.readFileSync(path.join(__dirname, "../../frontend/ocr.js"), "utf8");
  assert.match(ocr, /workerBlobURL:\s*true/);
  const yaml = fs.readFileSync(path.join(__dirname, "../../infra/template.yaml"), "utf8");
  assert.match(yaml, /camera=\(self\), microphone=\(self\), geolocation=\(\)/);
  assert.match(yaml, /X-Frame-Options|FrameOption: DENY|FrameOptions/);
  assert.match(yaml, /63072000/);
  assert.match(yaml, /x-test-mode/);
  assert.match(yaml, /nodejs22/);
  assert.match(yaml, /arm64/);
  assert.match(yaml, /PAY_PER_REQUEST/);
});
