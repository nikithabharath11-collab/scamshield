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
    try {
      const headers = { ...(extra || {}) };
      if (body) headers["content-type"] = "application/json";
      const res = await fetch(base + path, { method, headers, body: body ? JSON.stringify(body) : undefined, signal: ctrl.signal });
      if (!res.ok && res.status >= 500) throw new Error("http-" + res.status);
      setOnline(true);
      const data = await res.json().catch(() => null);
      if (!res.ok) { const e = new Error("http-" + res.status); e.data = data; e.client = true; throw e; }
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
    async analyze(text) {
      const test = localStorage.getItem("ss_test") === "1";
      try {
        const r = await call("POST", "/analyze", test ? { text, test: true } : { text }, test ? { "x-test-mode": "true" } : {});
        r.where = "cloud"; return r;
      }
      catch { const r = Detector.analyze(text); r.where = "device"; if (test) r.test = true; return r; }
    },
    async report(rep) {
      const test = localStorage.getItem("ss_test") === "1" || rep.test === true;
      const payload = { ...rep, test };
      const headers = {};
      if (test) headers["x-test-mode"] = "true";
      if (rep.clientReportId) headers["x-idempotency-key"] = String(rep.clientReportId);
      if (test) { try { await call("POST", "/reports", payload, headers); } catch {} return { ok: true, where: "test", test: true }; }
      const r = { ...payload, createdAt: new Date().toISOString(), id: "local-" + Date.now().toString(36), sample: false };
      writeJ(MINE, [...readJ(MINE), r].slice(-50));
      try { await call("POST", "/reports", payload, headers); return { ok: true, where: "cloud" }; }
      catch { writeJ(QKEY, [...readJ(QKEY), payload]); return { ok: true, where: "device" }; }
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
