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
  assert.equal(manifest.id, "/");
  for (const size of ["192x192", "512x512"]) {
    for (const purpose of ["any", "maskable"]) {
      assert.ok(manifest.icons.some((i) => i.src === "/icon-" + size.split("x")[0] + ".png" && i.sizes === size && i.purpose === purpose), size + " " + purpose);
    }
  }
  assert.ok(manifest.icons.every((i) => i.purpose === "any" || i.purpose === "maskable"));
  assert.ok(manifest.icons.some((i) => i.src === "/icon-512.png" && i.sizes === "512x512"));
  const st = manifest.share_target;
  assert.equal(st.action, "/share-target");
  assert.equal(st.method, "POST");
  assert.equal(st.enctype, "multipart/form-data");
  assert.equal(st.params.title, "title");
  assert.equal(st.params.text, "text");
  assert.equal(st.params.url, "url");
  assert.equal(st.params.files.length, 1);
  assert.equal(st.params.files[0].name, "screenshot");
  assert.ok(st.params.files[0].accept.includes("image/*"));
  for (const ext of [".png", ".jpg", ".jpeg", ".webp"]) assert.ok(st.params.files[0].accept.includes(ext), ext);
});

test("service worker precaches the shell and serves shared links offline", () => {
  const sw = fs.readFileSync(path.join(root, "sw.js"), "utf8");
  for (const file of ["/", "/index.html", "/styles.css", "/bundle.js", "/qr.js", "/jsqr.min.js", "/manifest.json", "/favicon.svg", "/icon-192.png", "/icon-512.png", "/india-map.js"]) {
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

test("service worker takes shared screenshots and text via POST /share-target", () => {
  const sw = fs.readFileSync(path.join(root, "sw.js"), "utf8");
  assert.match(sw, /scamshield-shell-v8/);
  assert.match(sw, /request\.method === "POST" && path === "\/share-target"/);
  assert.match(sw, /await request\.formData\(\)/);
  assert.match(sw, /formData\.get\("screenshot"\)/);
  assert.match(sw, /typeof file\.arrayBuffer === "function" && file\.size > 0/);
  assert.match(sw, /scamshield-share-tmp/);
  assert.match(sw, /\/__shared_image__/);
  assert.match(sw, /Response\.redirect\("\/\?shared_image=1", 303\)/);
  assert.match(sw, /Response\.redirect\(combined \? "\/\?text=" \+ encodeURIComponent\(combined\)/);
  // the activate cleanup must not wipe the parked screenshot
  assert.match(sw, /k !== SHARE_CACHE/);
});

test("a shared screenshot is read from the temp cache and run through the same scan as the Screenshot button", async () => {
  const app = fs.readFileSync(path.join(root, "app.js"), "utf8");
  assert.match(app, /async function analyzeImage\(file\)/);
  assert.match(app, /analyzeImage\(file\);\n    \}/);
  assert.match(app, /takeSharedImage\(location\.search, window\.caches, history, location\)/);
  const { takeSharedImage } = require("../../frontend/share-target.js");
  const store = new Map([["/__shared_image__", { headers: { get: (h) => ({ "X-Filename": "shot.png" })[h] || null }, blob: async () => new Blob(["x"], { type: "image/png" }) }]]);
  const cachesApi = { open: async () => ({ match: async (k) => store.get(k), delete: async (k) => store.delete(k) }) };
  let url = null;
  const file = await takeSharedImage("?shared_image=1", cachesApi, { replaceState: (a, b, u) => { url = u; } }, { pathname: "/", hash: "" });
  assert.equal(file.name, "shot.png");
  assert.equal(file.type, "image/png");
  assert.equal(store.size, 0);
  assert.equal(url, "/");
  assert.equal(await takeSharedImage("?text=hi", cachesApi, null, null), null);
});
