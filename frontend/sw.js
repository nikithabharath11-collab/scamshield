/*
 * App shell for offline use. Navigation requests, including /?text=&url= from
 * Android share, fall back to the cached index.html so the page can read the query.
 */
const CACHE = "scamshield-shell-v3";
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
  "/config.js",
  "/i18n.js",
  "/facts.js",
  "/detector.js",
  "/sample-reports.js",
  "/stats.js",
  "/api.js",
  "/ocr.js",
  "/share-target.js",
  "/app.js",
];
const OPTIONAL = new Set(["/bundle.js"]);
const API = ["/analyze", "/reports", "/stats", "/lookup", "/explain", "/health", "/robots.txt", "/sitemap.xml"];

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
    await Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)));
    await self.clients.claim();
  })());
});

function pathOf(request) {
  return new URL(request.url).pathname;
}

self.addEventListener("fetch", (event) => {
  const request = event.request;
  const path = pathOf(request);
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

  event.respondWith((async () => {
    const cached = await caches.match(request);
    if (cached) return cached;
    try {
      const net = await fetch(request);
      if (net && net.ok && SHELL.includes(path)) {
        const cache = await caches.open(CACHE);
        cache.put(path, net.clone());
      }
      return net;
    } catch {
      return (await caches.match(path)) || Response.error();
    }
  })());
});
