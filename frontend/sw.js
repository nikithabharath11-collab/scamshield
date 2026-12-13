/*
 * App shell for offline use. Navigation requests, including /?text=&url= from
 * Android share, fall back to the cached index.html so the page can read the query.
 */
const CACHE = "scamshield-shell-v8";
const SHARE_CACHE = "scamshield-share-tmp";
const SHARED_IMAGE_KEY = "/__shared_image__";
const SHELL = [
  "/",
  "/index.html",
  "/styles.css",
  "/bundle.js",
  "/qr.js",
  "/jsqr.min.js",
  "/manifest.json",
  "/favicon.svg",
  "/icon-192.png",
  "/icon-512.png",
  "/apple-touch-icon.png",
  "/hero-shield-india.png",
  "/family-guide-india.png",
  "/config.js",
  "/i18n.js",
  "/facts.js",
  "/detector.js",
  "/sample-reports.js",
  "/india-map.js",
  "/stats.js",
  "/idintel.js",
  "/api.js",
  "/ocr.js",
  "/share-target.js",
  "/app.js",
];
const OPTIONAL = new Set(["/bundle.js"]);
const API = ["/analyze", "/reports", "/report", "/dispute", "/stats", "/lookup", "/explain", "/health", "/robots.txt", "/sitemap.xml"];

self.addEventListener("install", (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE);
    await Promise.all(SHELL.map(async (path) => {
      const res = await fetch(path, { cache: "no-cache" });
      if (res && res.ok) await cache.put(path === "/" ? "/index.html" : path, res.clone());
      else if (!OPTIONAL.has(path)) throw new Error("missing " + path);
    }));
    await self.skipWaiting();
  })());
});

self.addEventListener("activate", (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys.filter((k) => k !== CACHE && k !== SHARE_CACHE).map((k) => caches.delete(k)));
    await self.clients.claim();
  })());
});

function pathOf(request) {
  return new URL(request.url).pathname;
}

function clean(value) {
  return String(value || "").replace(/\s+/g, " ").trim();
}

// Same rule as share-target.js: title + text + url, without repeating a link already in the text.
function combineShared(title, text, url) {
  title = clean(title); text = clean(text); url = clean(url);
  const parts = [];
  const push = (s) => { if (s && !parts.some((p) => p === s || p.includes(s))) parts.push(s); };
  push(title);
  push(text);
  if (url && !title.includes(url) && !text.includes(url)) push(url);
  return parts.join("\n").trim();
}

// Android Share sheet -> POST /share-target (multipart). A shared screenshot is parked in a
// temporary cache and the page opens with ?shared_image=1 to scan it; text/links go to ?text=.
async function handleShareTarget(request) {
  try {
    const formData = await request.formData();
    const file = formData.get("screenshot");
    if (file && typeof file.arrayBuffer === "function" && file.size > 0) {
      const tmp = await caches.open(SHARE_CACHE);
      await tmp.put(SHARED_IMAGE_KEY, new Response(file, {
        headers: { "Content-Type": file.type || "image/png", "X-Filename": file.name || "shared-screenshot.png" },
      }));
      return Response.redirect("/?shared_image=1", 303);
    }
    const combined = combineShared(formData.get("title"), formData.get("text"), formData.get("url"));
    return Response.redirect(combined ? "/?text=" + encodeURIComponent(combined) : "/", 303);
  } catch {
    return Response.redirect("/", 303);
  }
}

self.addEventListener("fetch", (event) => {
  const request = event.request;
  const path = pathOf(request);
  if (request.method === "POST" && path === "/share-target") {
    event.respondWith(handleShareTarget(request));
    return;
  }
  if (path.startsWith("/api/") || API.some((p) => path === p)) {
    event.respondWith((async () => {
      try { return await fetch(request); }
      catch {
        return new Response(JSON.stringify({ error: "offline" }), { status: 503, headers: { "content-type": "application/json" } });
      }
    })());
    return;
  }
  if (request.method !== "GET") return;

  if (request.mode === "navigate" || path === "/") {
    event.respondWith((async () => {
      try {
        const net = await fetch(request);
        if (net && net.ok) {
          const cache = await caches.open(CACHE);
          cache.put("/index.html", net.clone());
          return net;
        }
      } catch { /* offline */ }
      return (await caches.match("/index.html")) || (await caches.match("/")) || Response.error();
    })());
    return;
  }

  // Static files: network-first so new deploys show up immediately when online,
  // falling back to the cached copy only when the network is unavailable (offline / Airplane Mode).
  event.respondWith((async () => {
    const cache = await caches.open(CACHE);
    try {
      const net = await fetch(request, { cache: "no-cache" });
      if (net && net.ok) {
        cache.put(request, net.clone());
        if (SHELL.includes(path) && request.url !== new URL(path, self.location.origin).href) cache.put(path, net.clone());
        return net;
      }
      const cached = (await cache.match(request)) || (await cache.match(path, { ignoreSearch: true }));
      return cached || net;
    } catch {
      return (await cache.match(request)) || (await cache.match(path, { ignoreSearch: true })) || Response.error();
    }
  })());
});
