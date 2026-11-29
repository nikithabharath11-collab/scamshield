// node --test backend/tests/*.test.js
const test = require("node:test");
const assert = require("node:assert");
const D = require("../src/detector.js");

const cases = [
  ["Dear Customer your SBI YONO account will be blocked today. Update your PAN KYC immediately: http://sbi-kyc-update.xyz/login", "scam", "kyc"],
  ["Dear consumer, your electricity power will be disconnected tonight at 9.30 pm because your previous month bill was not updated. Please immediately contact our electricity officer 9876543210", "scam", "electricity"],
  ["IndiaPost: Your parcel is on hold due to incomplete address. Update within 24 hours: https://bit.ly/3xYzIP", "scam", "parcel"],
  ["Congratulations! You have won Rs 25,00,000 in KBC lucky draw. Pay processing fee to winner@ybl to claim.", "scam", "lottery"],
  ["Part time job! Earn Rs 3000 daily by liking YouTube videos. Join telegram task group t.me/earnfast", "suspicious", "job"],
  ["This is CBI officer. A parcel with drugs in your name is seized. Money laundering case registered against you. Stay on video call, you are under digital arrest.", "scam", "digital_arrest"],
  ["I sent Rs 5000 by mistake to your number, please approve the request to refund it.", "suspicious", "upi"],
  ["Download SBI reward app to redeem points expiring today: sbi-rewards.apk", "scam", null],
  ["आपका बिजली कनेक्शन आज रात काट दिया जाएगा। तुरंत इस नंबर पर कॉल करें 9123456789", "scam", "electricity"],
  ["Sir please share the OTP you received, it is for your KYC verification", "scam", "kyc"],
];
for (const [text, minVerdict, type] of cases) {
  test("flags: " + text.slice(0, 40), () => {
    const r = D.analyze(text);
    const rank = { safe: 0, suspicious: 1, scam: 2 };
    assert.ok(rank[r.verdict] >= rank[minVerdict], `${r.verdict} (${r.score}) < ${minVerdict}`);
    if (type) assert.equal(r.scamType, type);
    assert.ok(r.signals.length > 0 && r.advice.length > 2);
  });
}

const safe = [
  "123456 is your OTP for txn of Rs 499 at Amazon. Do not share it with anyone. -HDFC Bank",
  "Hi beta, dinner at 8? Mummy",
  "Your Amazon order has shipped. Track at https://www.amazon.in/orders",
  "Rs 1,200 credited to your a/c XX1234 on 28-Nov. Avl bal Rs 5,430. -SBI",
  "Kal college 9 baje hai, notes le aana",
];
for (const text of safe) {
  test("safe: " + text.slice(0, 40), () => {
    const r = D.analyze(text);
    assert.equal(r.verdict, "safe", JSON.stringify(r.signals.map((s) => s.id)));
  });
}

test("link analysis: official vs lookalike", () => {
  const l = D.analyzeLinks("go to https://www.onlinesbi.sbi and not http://onlinesbi-secure.top/x");
  assert.equal(l[0].official, true);
  assert.ok(l[1].flags.some((f) => f.startsWith("lookalike")));
});

test("frontend copy of detector is identical", () => {
  const fs = require("fs"), path = require("path");
  const a = fs.readFileSync(path.join(__dirname, "../src/detector.js"), "utf8");
  const b = fs.readFileSync(path.join(__dirname, "../../frontend/detector.js"), "utf8");
  assert.equal(a, b, "run: npm run sync");
});
