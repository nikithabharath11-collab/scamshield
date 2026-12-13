/*
 * Text handed to ScamShield from Android Share (Web Share Target) or a ?text= link.
 * The same file runs in the browser and in node tests.
 */
(function (root) {
  function clean(value) {
    return String(value || "").replace(/\s+/g, " ").trim();
  }
  function shareTextFromSearch(search) {
    const q = new URLSearchParams(String(search || "").replace(/^\?/, ""));
    const title = clean(q.get("title"));
    const text = clean(q.get("text"));
    const url = clean(q.get("url"));
    if (!title && !text && !url) return "";
    const parts = [];
    const push = (s) => { if (s && !parts.some((p) => p === s || p.includes(s))) parts.push(s); };
    push(title);
    push(text);
    if (url && !title.includes(url) && !text.includes(url)) push(url);
    return parts.join("\n").trim();
  }
  // A screenshot shared from Android arrives as /?shared_image=1; the service worker parked it in
  // the "scamshield-share-tmp" cache. Returns it as a File (and removes it from the cache) or null.
  async function takeSharedImage(search, cachesApi, hist, loc) {
    const q = new URLSearchParams(String(search || "").replace(/^\?/, ""));
    if (!q.get("shared_image")) return null;
    let file = null;
    try {
      const store = cachesApi && (await cachesApi.open("scamshield-share-tmp"));
      const hit = store && (await store.match("/__shared_image__"));
      if (hit) {
        const blob = await hit.blob();
        const name = hit.headers.get("X-Filename") || "shared-screenshot.png";
        file = new File([blob], name, { type: blob.type || hit.headers.get("Content-Type") || "image/png" });
        await store.delete("/__shared_image__");
      }
    } catch { /* cache unavailable */ }
    try {
      if (hist && loc) {
        q.delete("shared_image");
        const rest = q.toString();
        hist.replaceState({}, "", loc.pathname + (rest ? "?" + rest : "") + loc.hash);
      }
    } catch { /* ignore */ }
    return file;
  }
  const api = { shareTextFromSearch, takeSharedImage };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else { root.shareTextFromSearch = shareTextFromSearch; root.takeSharedImage = takeSharedImage; }
})(typeof window !== "undefined" ? window : globalThis);
