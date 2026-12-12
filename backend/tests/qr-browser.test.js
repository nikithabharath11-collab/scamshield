// Decodes a generated QR in real Chrome with BarcodeDetector removed, using the same
// qr.js and the same content-security policy the app serves.
const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const http = require("http");
const { spawn } = require("child_process");

process.env.LOCAL_STORE_FILE = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "ss-qr-")), "r.json");
delete process.env.TABLE_NAME;
delete process.env.ENABLE_BEDROCK;
delete process.env.SITE_ORIGIN;

const CHROME = ["/opt/google/chrome/chrome", "/usr/local/bin/google-chrome", "/usr/bin/google-chrome", "/usr/bin/chromium"].find((p) => fs.existsSync(p));
const PAYLOAD = "upi://pay?pa=rahul@okaxis&pn=SBI%20Refund&am=15000&tn=refund";

function listen(server) {
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));
}

test("jsQR decodes a generated QR when BarcodeDetector is missing", { timeout: 90000, skip: CHROME ? false : "Chrome is not installed" }, async () => {
  const qrjs = fs.readFileSync(path.join(__dirname, "../../frontend/qr.js"));
  const jsqr = fs.readFileSync(path.join(__dirname, "../../frontend/jsqr.min.js"));
  const { securityHeaders } = require("../src/index.js");
  const headers = securityHeaders(false);
  const payloadJson = JSON.stringify(PAYLOAD);
  const runjs = `delete window.BarcodeDetector;
window.addEventListener("error", function (e) { document.documentElement.setAttribute("data-qr", "err:" + e.message); });
const payload = ${payloadJson};
function load(src) {
  return new Promise(function (ok, fail) {
    const s = document.createElement("script");
    s.src = src; s.onload = ok; s.onerror = function () { fail(new Error("load " + src)); };
    document.head.appendChild(s);
  });
}
(async function () {
  try {
    await load("https://cdn.jsdelivr.net/npm/qrcode-generator@1.4.4/qrcode.js");
    const qr = qrcode(0, "M");
    qr.addData(payload);
    qr.make();
    const n = qr.getModuleCount();
    const scale = 8;
    const canvas = document.createElement("canvas");
    canvas.width = canvas.height = n * scale;
    qr.renderTo2dContext(canvas.getContext("2d"), scale);
    const fromCanvas = await Qr.decodeCanvas(canvas);
    const blob = await new Promise(function (ok) { canvas.toBlob(ok, "image/png"); });
    const fromFile = await Qr.decodeFile(new File([blob], "qr.png", { type: "image/png" }));
    const ok = fromCanvas === payload && fromFile === payload && typeof window.BarcodeDetector !== "function";
    document.documentElement.setAttribute("data-qr", ok ? "ok" : "fail");
    document.body.textContent = ok ? "decoded" : ("canvas=" + fromCanvas + " file=" + fromFile);
  } catch (e) {
    document.documentElement.setAttribute("data-qr", "err:" + (e && e.message));
    document.body.textContent = String(e && e.message || e);
  }
})();
`;
  const page = `<!doctype html><html><head><title>qr</title></head><body><script src="/qr.js"></script><script src="/run.js"></script></body></html>`;
  const server = http.createServer((req, res) => {
    const url = req.url.split("?")[0];
    if (url === "/qr.js") {
      res.writeHead(200, { ...headers, "content-type": "text/javascript; charset=utf-8" });
      res.end(qrjs);
      return;
    }
    if (url === "/jsqr.min.js") {
      res.writeHead(200, { ...headers, "content-type": "application/javascript; charset=utf-8" });
      res.end(jsqr);
      return;
    }
    if (url === "/run.js") {
      res.writeHead(200, { ...headers, "content-type": "text/javascript; charset=utf-8" });
      res.end(runjs);
      return;
    }
    res.writeHead(200, { ...headers, "content-type": "text/html; charset=utf-8" });
    res.end(page);
  });
  const port = await listen(server);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ss-chrome-"));
  const chrome = spawn(CHROME, [
    "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
    "--remote-debugging-port=0", `--user-data-dir=${dir}`, "about:blank",
  ], { stdio: ["ignore", "ignore", "pipe"] });
  let err = "";
  const devPort = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("chrome did not open a debugging port\n" + err)), 8000);
    chrome.stderr.on("data", (c) => {
      err += c;
      const m = String(c).match(/127\.0\.0\.1:(\d+)/);
      if (m) { clearTimeout(timer); resolve(Number(m[1])); }
    });
  });
  const targets = await new Promise((resolve, reject) => {
    http.get("http://127.0.0.1:" + devPort + "/json/list", (res) => {
      let d = ""; res.on("data", (c) => { d += c; }); res.on("end", () => resolve(JSON.parse(d)));
    }).on("error", reject);
  });
  const ws = new WebSocket(targets.find((t) => t.type === "page").webSocketDebuggerUrl);
  await new Promise((resolve) => { ws.addEventListener("open", resolve); });
  let seq = 0;
  const waiters = new Map();
  ws.addEventListener("message", (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.id && waiters.has(msg.id)) waiters.get(msg.id)(msg);
  });
  const send = (method, params) => new Promise((resolve) => {
    const id = ++seq;
    waiters.set(id, resolve);
    ws.send(JSON.stringify({ id, method, params }));
  });
  await send("Page.enable");
  await send("Page.navigate", { url: "http://127.0.0.1:" + port + "/" });
  let result = "";
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    const reply = await send("Runtime.evaluate", { expression: "document.documentElement.getAttribute('data-qr') || ''", returnByValue: true });
    result = reply.result && reply.result.result && reply.result.result.value || "";
    if (result) break;
    await new Promise((r) => setTimeout(r, 200));
  }
  const body = await send("Runtime.evaluate", { expression: "document.body ? document.body.textContent : ''", returnByValue: true });
  ws.close();
  chrome.kill("SIGKILL");
  server.close();
  assert.equal(result, "ok", (body.result && body.result.result && body.result.result.value) || err.slice(0, 300));
});
