/*
 * API client with automatic on-device fallback, so the demo never breaks:
 *  - analyze(): tries Lambda; if unreachable, runs the SAME detector.js in the browser.
 *  - report():  queued in localStorage if offline, flushed when the API is back.
 *  - stats():   from API; offline => computed in the browser from sample + your queued reports.
 */
(function () {
  const cfg = window.SS_CONFIG || {};
  const base = (cfg.apiBase || "").replace(/\/$/, "");
  const QKEY = "ss_pending_reports", MINE = "ss_my_reports";
  let online = false; const subs = [];
  const setOnline = (v) => { if (v !== online) { online = v; subs.forEach((f) => f(v)); } };
  const readJ = (k) => { try { return JSON.parse(localStorage.getItem(k)) || []; } catch { return []; } };
  const writeJ = (k, v) => localStorage.setItem(k, JSON.stringify(v));

  async function call(method, path, body, extra) {
    if (!base) throw new Error("no-api");
    const ctrl = new AbortController(); const timer = setTimeout(() => ctrl.abort(), 4000);
    const headers = Object.assign({}, body ? { "content-type": "application/json" } : {}, extra || {});
    try {
      const res = await fetch(base + path, { method, headers, body: body ? JSON.stringify(body) : undefined, signal: ctrl.signal });
      if (!res.ok && res.status >= 500) throw new Error("http-" + res.status);
      setOnline(true);
      const data = await res.json().catch(() => null);
      if (!res.ok) { const e = new Error("http-" + res.status); e.data = data; e.client = true; e.status = res.status; throw e; }
      return data;
    } catch (e) { if (!e.client) setOnline(false); throw e; } finally { clearTimeout(timer); }
  }

  async function flush() {
    const q = readJ(QKEY); if (!q.length) return;
    const left = [];
    for (const r of q) { try { await call("POST", "/reports", r); } catch (e) { if (!e.client) left.push(r); } }
    writeJ(QKEY, left);
  }

  window.Api = {
    get online() { return online; },
    onStatus(f) { subs.push(f); },
    async ping() { try { await call("GET", "/health"); await flush(); } catch {} },
    async analyze(text, opts) {
      const test = !!(opts && opts.test);
      const body = test ? { text, test: true } : { text };
      const headers = test ? { "x-test-mode": "1" } : undefined;
      try { const r = await call("POST", "/analyze", body, headers); r.where = "cloud"; return r; }
      catch { const r = Detector.analyze(text); r.where = "device"; r.testMode = test; return r; }
    },
    async report(rep) {
      if (rep && rep.test) {
        try { await call("POST", "/reports", rep, { "x-test-mode": "1" }); } catch {}
        return { ok: true, where: "test", stored: false };
      }
      const r = { ...rep, createdAt: new Date().toISOString(), id: "local-" + Date.now().toString(36), sample: false };
      writeJ(MINE, [...readJ(MINE), r].slice(-50));
      try {
        const data = await call("POST", "/reports", rep);
        return { ok: true, where: "cloud", stored: !data || data.stored !== false, deduped: !!(data && data.deduped) };
      } catch (e) {
        if (e && e.status === 429) return { ok: false, where: "cloud", rateLimited: true };
        writeJ(QKEY, [...readJ(QKEY), rep]); return { ok: true, where: "device" };
      }
    },
    async stats() {
      try { const s = await call("GET", "/stats"); s.where = "cloud"; return s; }
      catch {
        const s = computeStats([...readJ(MINE), ...SAMPLE_REPORTS]); s.where = "device"; return s;
      }
    },
    async lookup(id) {
      try { return await call("GET", "/lookup?id=" + encodeURIComponent(id)); } catch (e) { return e && e.client && e.data ? null : null; }
    },
    async explain(text, lang) {
      if (!cfg.explainEnabled) return null;
      try { const r = await call("POST", "/explain", { text, lang }); return r && r.text; } catch { return null; }
    },
  };
})();
