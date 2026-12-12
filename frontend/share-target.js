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
  const api = { shareTextFromSearch };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.shareTextFromSearch = shareTextFromSearch;
})(typeof window !== "undefined" ? window : globalThis);
