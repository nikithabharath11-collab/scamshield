const test = require("node:test");
const assert = require("node:assert");
const os = require("os"), path = require("path"), fs = require("fs");
process.env.LOCAL_STORE_FILE = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "ss-")), "r.json");
delete process.env.TABLE_NAME;
const { handler } = require("../src/index.js");
const ev = (method, rawPath, body) => ({ rawPath, requestContext: { http: { method } }, body: body ? JSON.stringify(body) : undefined });

test("health", async () => { const r = await handler(ev("GET", "/health")); assert.equal(r.statusCode, 200); });
test("analyze", async () => {
  const r = await handler(ev("POST", "/analyze", { text: "Your electricity will be disconnected tonight 9.30 call 9876543210 immediately" }));
  assert.equal(r.statusCode, 200); assert.equal(JSON.parse(r.body).verdict, "scam");
});
test("analyze validation", async () => {
  assert.equal((await handler(ev("POST", "/analyze", { text: "" }))).statusCode, 400);
  assert.equal((await handler(ev("POST", "/analyze", { text: "x".repeat(5000) }))).statusCode, 413);
});
test("report + stats", async () => {
  const r = await handler(ev("POST", "/reports", { type: "kyc", city: "Bengaluru", channel: "sms", score: 90 }));
  assert.equal(r.statusCode, 201);
  const s = JSON.parse((await handler(ev("GET", "/stats"))).body);
  assert.equal(s.real, 1); assert.equal(s.sample, 40); assert.equal(s.total, 41);
  assert.ok(s.byCity.find((c) => c.city === "Bengaluru").real === 1);
});
test("explain disabled by default", async () => {
  assert.equal((await handler(ev("POST", "/explain", { text: "hi" }))).statusCode, 404);
});
test("unknown route", async () => { assert.equal((await handler(ev("GET", "/nope"))).statusCode, 404); });
