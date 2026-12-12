const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");

process.env.LOCAL_STORE_FILE = path.join(require("os").tmpdir(), "ss-pwa-" + Date.now() + ".json");
delete process.env.TABLE_NAME;
const { staticMeta } = require("../src/index.js");
const { shareTextFromSearch } = require("../../frontend/share-target.js");

const root = path.join(__dirname, "../../frontend");

test("manifest is a valid installable India app with share target", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(root, "manifest.json"), "utf8"));
  assert.equal(manifest.name, "ScamShield — India Scam Checker");
  assert.equal(manifest.short_name, "ScamShield");
  assert.equal(manifest.start_url, "/");
  assert.equal(manifest.display, "standalone");
  assert.equal(manifest.background_color, "#F5F7FA");
  assert.equal(manifest.theme_color, "#0B1F4D");
  assert.ok(manifest.icons.some((i) => i.src === "/icon-192.png" && i.sizes === "192x192" && i.purpose === "any maskable"));
  assert.ok(manifest.icons.some((i) => i.src === "/icon-512.png" && i.sizes === "512x512"));
  assert.equal(manifest.share_target.action, "/");
  assert.equal(manifest.share_target.method, "GET");
  assert.deepEqual(manifest.share_target.params, { title: "title", text: "text", url: "url" });
});

test("service worker precaches the shell and serves shared links offline", () => {
  const sw = fs.readFileSync(path.join(root, "sw.js"), "utf8");
  for (const file of ["/", "/index.html", "/styles.css", "/bundle.js", "/qr.js", "/jsqr.min.js", "/manifest.json", "/favicon.svg", "/icon-192.png", "/icon-512.png"]) {
    assert.ok(sw.includes('"' + file + '"'), file);
  }
  assert.match(sw, /request\.mode === "navigate"/);
  assert.match(sw, /caches\.match\("\/index\.html"\)/);
  assert.ok(fs.existsSync(path.join(root, "jsqr.min.js")));
  assert.match(fs.readFileSync(path.join(root, "qr.js"), "utf8"), /\/jsqr\.min\.js/);
});

test("static files get the right MIME type and the service worker is not cached", () => {
  assert.equal(staticMeta("/manifest.json").type, "application/manifest+json; charset=utf-8");
  assert.equal(staticMeta("/sw.js").type, "application/javascript; charset=utf-8");
  assert.equal(staticMeta("/sw.js").cache, "no-cache");
  assert.equal(staticMeta("/jsqr.min.js").type, "application/javascript; charset=utf-8");
  assert.equal(staticMeta("/icon-192.png").type, "image/png");
  assert.equal(staticMeta("/icon-512.png").type, "image/png");
  assert.equal(staticMeta("/apple-touch-icon.png").type, "image/png");
});

test("a shared link fills the box and starts the check", () => {
  const app = fs.readFileSync(path.join(root, "app.js"), "utf8");
  assert.match(app, /shareTextFromSearch\(location\.search\)/);
  assert.match(app, /history\.replaceState\(\{\}, "", location\.pathname \+ location\.hash\)/);
  assert.match(app, /if \(shared\) runCheck\(\)/);
  assert.match(app, /navigator\.serviceWorker\.register\("\/sw\.js"\)/);
  assert.match(app, /beforeinstallprompt/);
});

test("share target text, title and url are combined without repeating the link", () => {
  assert.equal(shareTextFromSearch(""), "");
  assert.equal(
    shareTextFromSearch("?text=Your+SBI+KYC+is+blocked+click+http://sbi-kyc.xyz"),
    "Your SBI KYC is blocked click http://sbi-kyc.xyz"
  );
  assert.equal(
    shareTextFromSearch("?title=WhatsApp&text=Do+not+pay&url=http://sbi-kyc.xyz"),
    "WhatsApp\nDo not pay\nhttp://sbi-kyc.xyz"
  );
  assert.equal(
    shareTextFromSearch("?text=see+http://sbi-kyc.xyz+now&url=http://sbi-kyc.xyz"),
    "see http://sbi-kyc.xyz now"
  );
});
