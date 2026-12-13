// Lookup & zero-report intelligence: TRAI 1600/140, foreign numbers, UPI handles/keywords,
// upi://pay extraction, SMS DLT headers, Red/Amber/Grey tiers, device rate limit, dispute, enriched /analyze.
const test = require("node:test");
const assert = require("node:assert");
const os = require("os"), path = require("path"), fs = require("fs");
process.env.LOCAL_STORE_FILE = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "ss-lk-")), "r.json");
delete process.env.TABLE_NAME;
const I = require("../src/idintel.js");
const { handler } = require("../src/index.js");
const ev = (method, rawPath, body, qs, ip) => ({ rawPath, requestContext: { http: { method, sourceIp: ip || "198.51.100.7" } }, body: body ? JSON.stringify(body) : undefined, queryStringParameters: qs });
const call = async (...a) => { const r = await handler(ev(...a)); return { status: r.statusCode, body: JSON.parse(r.body) }; };

test("phone formats people paste all normalize to the same mobile", () => {
  for (const s of ["+91 98765-43210", "09876543210", "98765 43210", "(+91) 98765 43210", "919876543210"]) {
    const n = I.normalize(s); assert.equal(n.sub, "mobile", s); assert.equal(n.value, "9876543210");
  }
  assert.equal(I.mask(I.normalize("9312345667")), "93XXXXXX67");
});
test("TRAI 1600 series = official bank / govt calls (neutral, still never share OTP)", () => {
  for (const s of ["1600-123-4567", "+91 1600 123456", "1600123456"]) assert.equal(I.normalize(s).sub, "trai1600", s);
  const i = I.inspect("1600-123-4567");
  assert.match(i.info[0].text, /official TRAI series/);
  assert.ok(i.advice.some((a) => /OTP/.test(a)));
  assert.equal(I.verdict(i, null).level, "grey");
});
test("TRAI 140 series = promotional call", () => {
  const i = I.inspect("1401234567"); assert.equal(i.sub, "trai140");
  assert.match(i.info[0].text, /promotional \/ marketing call/);
  assert.equal(I.verdict(i, null).level, "grey");
});
test("foreign numbers (+92 +84 +855 +62, 00 prefix) -> Amber warning", () => {
  for (const [s, cc] of [["+92 300 1234567", "92"], ["+84 912 345 678", "84"], ["+855 12 345 678", "855"], ["+62 812 3456 7890", "62"], ["0092 300 1234567", "92"], ["+1 415 555 0100", "1"]]) {
    const i = I.inspect(s); assert.equal(i.sub, "foreign", s);
    assert.match(i.warnings[0].text, new RegExp("Foreign number \\(\\+" + cc));
    assert.equal(I.verdict(i, null).level, "amber", s);
  }
});
test("Indian mobile claiming to be a bank / govt -> Amber with 1600 message; no claim -> Grey", () => {
  const v = I.verdict(I.inspect("98765 43210", { claimedAs: "bank" }), null);
  assert.equal(v.level, "amber");
  assert.match(v.headline, /^No reports yet, but this is a normal mobile number claiming to be a bank\. Real Indian banks .*1600/);
  assert.equal(I.verdict(I.inspect("9876543210", { claimedAs: "govt" }), null).level, "amber");
  assert.equal(I.verdict(I.inspect("9876543210"), null).level, "grey");
  assert.match(I.verdict(I.inspect("9876543210"), null).headline, /doesn't mean it's safe/);
});
test("invalid 10-digit format -> format warning", () => {
  const i = I.inspect("4123456789"); assert.equal(i.sub, "invalid"); assert.match(i.warnings[0].text, /not a valid Indian mobile/);
});
test("UPI: real handle vs unknown handle, always the safety line", () => {
  const ok = I.inspect("ramesh.k@okaxis");
  assert.equal(ok.warnings.length, 0); assert.ok(ok.advice.includes(I.UPI_SAFETY));
  const bad = I.inspect("ramesh@quickpayz");
  assert.ok(bad.warnings.some((w) => w.id === "upi_unknown_handle")); assert.ok(bad.advice.includes(I.UPI_SAFETY));
  assert.equal(I.verdict(bad, null).level, "amber");
  assert.equal(I.UPI_SAFETY, "Before paying, check the name your UPI app shows. If it's not who you expected, stop.");
});
test("UPI: bank name on unrelated handle + suspicious keywords", () => {
  for (const s of ["sbi.refund@ybl", "hdfc.kyc@paytm", "icici.support@axl"]) {
    const i = I.inspect(s); const ids = i.warnings.map((w) => w.id);
    assert.ok(ids.includes("upi_bank_unrelated"), s); assert.ok(ids.includes("upi_keyword"), s);
    assert.equal(I.verdict(i, null).level, "amber");
  }
  assert.ok(I.inspect("cashback.reward@ybl").warnings.some((w) => w.id === "upi_keyword"));
  assert.ok(!I.inspect("rahul.sbi@oksbi").warnings.some((w) => w.id === "upi_bank_unrelated"));
});
test("upi://pay link -> pa= UPI ID extracted and inspected", () => {
  const n = I.normalize("upi://pay?pa=sbi.refund@ybl&pn=SBI%20Refund&am=4999&cu=INR");
  assert.equal(n.kind, "upi"); assert.equal(n.value, "sbi.refund@ybl"); assert.equal(n.sub, "upi_link");
  const i = I.inspect(n); assert.equal(i.badge, "upi_link");
  assert.ok(i.warnings.some((w) => w.id === "upi_link_amount" && /4999/.test(w.text)));
  assert.ok(i.advice.includes(I.UPI_SAFETY));
});
test("TRAI SMS sender headers -S -T -G -P", () => {
  const cases = [["VM-SBIBNK-S", "S", /Service/], ["AX-HDFCBK-T", "T", /Transactional/], ["JD-MYGOVT-G", "G", /Government/], ["AD-PROMO-P", "P", /Promotional/]];
  for (const [s, suf, re] of cases) {
    const n = I.normalize(s); assert.equal(n.kind, "sms", s); assert.equal(n.suffix, suf);
    const i = I.inspect(n); assert.match(i.info[0].text, re);
    assert.ok(i.info.some((x) => x.text === I.SMS_BANK_NOTE));
  }
  assert.ok(I.inspect("VM-SBIBNK-P").warnings.some((w) => w.id === "sms_bank_promo"));
  assert.equal(I.normalize("SBIBNK").sub, "sms_legacy");
});
test("verdict tiers: Red needs >= 3 distinct reporters, 1-2 = Amber early warning, 0 = Grey", () => {
  const i = I.inspect("9876543210"), now = "2026-12-12T10:00:00Z";
  const red = I.verdict(i, { reports: 23, distinctReporters: 5, topType: "kyc", lastReportedAt: "2026-12-10T09:00:00Z", cities: ["Bengaluru", "Delhi"] }, now);
  assert.equal(red.level, "red"); assert.equal(red.title, "Known scam");
  assert.equal(red.headline, "Reported 23 times · mostly KYC / bank scam · last report 2 days ago · Bengaluru, Delhi");
  const many = I.verdict(i, { reports: 9, distinctReporters: 1 }, now);
  assert.equal(many.level, "amber"); assert.match(many.headline, /Early warning: reported by 1 person/);
  assert.equal(I.verdict(i, { reports: 2, distinctReporters: 2 }, now).level, "amber");
  assert.equal(I.verdict(i, { reports: 0 }, now).level, "grey");
  assert.equal(I.relTime("2026-12-12T01:00:00Z", now), "today");
});
test("/lookup returns colored verdict + zero-report intelligence (online)", async () => {
  let r = await call("GET", "/lookup", null, { id: "98765 43210", claimedAs: "bank" });
  assert.equal(r.status, 200); assert.equal(r.body.verdictLevel, "amber"); assert.match(r.body.headline, /1600/); assert.equal(r.body.masked, "98XXXXXX10");
  r = await call("GET", "/lookup", null, { id: "VM-SBIBNK-S" });
  assert.equal(r.body.kind, "sms"); assert.equal(r.body.verdictLevel, "grey"); assert.ok(r.body.info.some((x) => /-S = Service/.test(x)));
  r = await call("GET", "/lookup", null, { id: "+92 300 1234567" });
  assert.equal(r.body.verdictLevel, "amber"); assert.equal(r.body.masked, "+92 30XXXXX67");
  r = await call("GET", "/lookup", null, { id: "upi://pay?pa=sbi.refund@ybl&am=100" });
  assert.equal(r.body.kind, "upi"); assert.equal(r.body.badge, "upi_link"); assert.ok(r.body.advice.includes(I.UPI_SAFETY));
  r = await call("GET", "/lookup", null, { id: "9000012345" }); // labelled SAMPLE demo data
  assert.equal(r.body.verdictLevel, "red"); assert.equal(r.body.sample, true); assert.match(r.body.headline, /Reported 23 times · mostly KYC/);
});
test("/report: distinct reporters drive Amber -> Red; same device does not count twice", async () => {
  const id = "8123456789";
  let r = await call("POST", "/report", { id, type: "kyc", deviceId: "device-aaaa-1111", city: "Bengaluru" });
  assert.equal(r.status, 201); assert.equal(r.body.verdictLevel, "amber"); assert.equal(r.body.distinctReporters, 1);
  r = await call("POST", "/report", { id, type: "kyc", deviceId: "device-aaaa-1111" });
  assert.equal(r.body.reports, 2); assert.equal(r.body.distinctReporters, 1); assert.equal(r.body.verdictLevel, "amber");
  r = await call("POST", "/report", { id, type: "refund", deviceId: "device-bbbb-2222", city: "Delhi" });
  assert.equal(r.body.verdictLevel, "amber");
  r = await call("POST", "/report", { id, type: "kyc", deviceId: "device-cccc-3333" });
  assert.equal(r.body.verdictLevel, "red"); assert.equal(r.body.title, "Known scam"); assert.equal(r.body.topType, "kyc");
  assert.match(r.body.headline, /Reported 4 times · mostly KYC \/ bank scam · last report today · Bengaluru, Delhi/);
  const dir = path.dirname(process.env.LOCAL_STORE_FILE);
  const disk = fs.readdirSync(dir).map((f) => fs.readFileSync(path.join(dir, f), "utf8")).join("\n");
  assert.ok(!disk.includes(id) && !disk.includes("device-aaaa"), "only hashes stored");
});
test("/report: per-device limit of 5 per 24 hours", async () => {
  const dev = "device-limit-9999";
  for (let i = 0; i < 5; i++) assert.equal((await call("POST", "/report", { id: "70000000" + (10 + i), type: "other", deviceId: dev })).status, 201);
  const r = await call("POST", "/report", { id: "7000000020", type: "other", deviceId: dev });
  assert.equal(r.status, 429); assert.equal(r.body.error, "rate_limited"); assert.match(r.body.message, /5 reports in 24 hours/);
  assert.equal((await call("POST", "/report", { id: "1930", type: "other", deviceId: "device-x-12345678" })).status, 400);
});
test("/dispute records an owner dispute shown on the lookup", async () => {
  const r = await call("POST", "/dispute", { id: "8123456789", note: "This is my shop number", deviceId: "owner-device-1234" });
  assert.equal(r.status, 201); assert.match(r.body.message, /3 or more different people/);
  const l = await call("GET", "/lookup", null, { id: "8123456789" });
  assert.equal(l.body.disputes, 1); assert.ok(l.body.notes.some((n) => /disputed/.test(n)));
  assert.equal((await call("POST", "/dispute", { id: "nonsense" })).status, 400);
});
test("/analyze enriches idReports with verdicts for numbers / UPI IDs inside the message", async () => {
  const text = "Dear SBI customer your KYC is pending. Call 9123456780 or pay refund fee to sbi.refund@ybl. WhatsApp +92 300 1234567";
  const r = (await call("POST", "/analyze", { text })).body;
  const byKind = Object.fromEntries(r.idReports.map((x) => [x.sub || x.kind, x]));
  assert.equal(byKind.mobile.verdictLevel, "amber"); assert.match(byKind.mobile.reasons[0], /claiming to be a bank/);
  assert.equal(byKind.upi.verdictLevel, "amber"); assert.ok(byKind.upi.advice.includes(I.UPI_SAFETY));
  assert.equal(byKind.foreign.verdictLevel, "amber");
  for (const x of r.idReports) for (const k of ["reports", "distinctReporters", "verdictLevel", "reasons", "headline"]) assert.ok(k in x, k);
  const reported = (await call("POST", "/analyze", { text: "Electricity cut tonight, call 8123456789" })).body;
  assert.equal(reported.idReports[0].verdictLevel, "red"); assert.match(reported.idReports[0].headline, /Reported 4 times/);
});
test("frontend ships the shared idintel.js (offline) and the sw cache v8", () => {
  const root = path.join(__dirname, "../..");
  const html = fs.readFileSync(path.join(root, "frontend/index.html"), "utf8");
  assert.match(html, /<script src="idintel.js"><\/script>/);
  assert.match(html, /<script src="india-map.js"><\/script>/);
  assert.equal(fs.readFileSync(path.join(root, "frontend/idintel.js"), "utf8"), fs.readFileSync(path.join(root, "backend/src/idintel.js"), "utf8"));
  const sw = fs.readFileSync(path.join(root, "frontend/sw.js"), "utf8");
  assert.match(sw, /scamshield-shell-v8/); assert.match(sw, /"\/idintel.js"/); assert.match(sw, /"\/india-map.js"/);
  const app = fs.readFileSync(path.join(root, "frontend/app.js"), "utf8");
  for (const s of ["sancharsaathi.gov.in/sfc/", "cybercrime.gov.in", "lkPaste", "data-claim", "lkDisputeBtn"]) assert.ok(app.includes(s), s);
});
