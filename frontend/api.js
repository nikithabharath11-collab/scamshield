/*
 * API client with automatic on-device fallback, so the demo never breaks:
 *  - analyze(): tries Lambda; if unreachable, runs the SAME detector.js in the browser.
 *  - report():  queued in localStorage if offline, flushed when the API is back.
 *  - stats():   from API; offline => computed in the browser from sample + your queued reports.
 */
(function () {
  const cfg = window.SS_CONFIG || {};
  const base = (cfg.apiBase || "").replace(/\/$/, "");
  const QKEY = "ss_pending_reports", MINE = "ss_my_reports", IDQ = "ss_pending_id_reports", MYIDS = "ss_my_id_reports", RTIMES = "ss_report_times";
  const REPORT_MAX = 5, WINDOW = 24 * 3600 * 1000;
  function deviceId() {
    let d = localStorage.getItem("ss_device");
    if (!d || d.length < 8) { d = (crypto.randomUUID && crypto.randomUUID()) || (Date.now().toString(36) + Math.random().toString(36).slice(2, 12)); localStorage.setItem("ss_device", d); }
    return d;
  }
  // client-side mirror of the server's 5-per-24h device limit
  function quotaLeft() { const now = Date.now(); return REPORT_MAX - readJ(RTIMES).filter((x) => now - x < WINDOW).length; }
  function useQuota() { const now = Date.now(); writeJ(RTIMES, [...readJ(RTIMES).filter((x) => now - x < WINDOW), now]); }
  const LIMIT_MSG = "You've reached the limit of 5 reports in 24 hours from this device. Thank you for helping keep others safe — please try again tomorrow.";
  // On-device lookup (offline): zero-report checks + sample data + this device's own reports
  function localLookup(id, claimedAs) {
    const n = IdIntel.normalize(id); if (!n) return null;
    const intel = IdIntel.inspect(n, { claimedAs });
    const mine = readJ(MYIDS).filter((x) => x.key === n.kind + ":" + n.value);
    const types = {}; mine.forEach((x) => { types[x.type] = (types[x.type] || 0) + 1; });
    const stored = mine.length ? { reports: mine.length, distinctReporters: 1, types, lastAt: mine[mine.length - 1].at, cities: [] } : { reports: 0 };
    const r = IdIntel.mergeRep(stored, IdIntel.sampleFor(n));
    const v = IdIntel.verdict(intel, r);
    return { kind: n.kind, sub: n.sub, badge: intel.badge, label: intel.label, masked: intel.masked, reports: r.reports, distinctReporters: r.distinctReporters,
      topType: r.topType, lastReportedAt: r.lastReportedAt, cities: r.cities, disputes: 0, sample: r.sample,
      verdictLevel: v.level, title: v.title, headline: v.headline, reasons: v.reasons, info: v.info, advice: v.advice, notes: v.notes,
      link: intel.link ? { pn: intel.link.pn, am: intel.link.am } : null, where: "device" };
  }
  function localIdReports(text) {
    const claim = IdIntel.inferClaim(text);
    const ids = [...Detector.extractIds(text), ...IdIntel.extractForeign(text)];
    return ids.slice(0, 5).map((x) => localLookup(x.raw || x.value, claim)).filter(Boolean);
  }
  let online = false; let checked = false; const subs = [];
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
    const iq = readJ(IDQ); if (!iq.length) return;
    const ileft = [];
    for (const r of iq) { try { await call("POST", "/report", r); } catch (e) { if (!e.client) ileft.push(r); } }
    writeJ(IDQ, ileft);
  }

  window.Api = {
    get online() { return online; },
    onStatus(f) { subs.push(f); },
    get checked() { return checked; },
    get configured() { return !!base; },
    async ping() {
      if (typeof navigator !== "undefined" && navigator.onLine === false) { checked = true; setOnline(false); subs.forEach((f) => f(online)); return; }
      try { await call("GET", "/health"); await flush(); } catch {}
      if (!checked) { checked = true; subs.forEach((f) => f(online)); }
    },
    async analyze(text) {
      const test = localStorage.getItem("ss_test") === "1";
      try {
        const r = await call("POST", "/analyze", test ? { text, test: true } : { text }, test ? { "x-test-mode": "true" } : {});
        r.where = "cloud";
        if ((!r.idReports || !r.idReports.length)) r.idReports = localIdReports(text);
        return r;
      }
      catch {
        const r = Detector.analyze(text); r.where = "device"; if (test) r.test = true;
        r.ids = [...Detector.extractIds(text), ...IdIntel.extractForeign(text)].map((n) => ({ kind: n.kind, value: n.value, span: [n.start, n.end] }));
        r.idReports = localIdReports(text);
        return r;
      }
    },
    async report(rep) {
      const test = localStorage.getItem("ss_test") === "1" || rep.test === true;
      const payload = { ...rep, test };
      const headers = {};
      if (test) headers["x-test-mode"] = "true";
      if (rep.clientReportId) headers["x-idempotency-key"] = String(rep.clientReportId);
      if (test) { try { await call("POST", "/reports", payload, headers); } catch {} return { ok: true, where: "test", test: true }; }
      payload.deviceId = deviceId();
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
    async lookup(id, claimedAs) {
      try {
        const r = await call("GET", "/lookup?id=" + encodeURIComponent(id) + (claimedAs ? "&claimedAs=" + encodeURIComponent(claimedAs) : ""));
        r.where = "cloud"; return r;
      } catch (e) { if (e && e.client) return null; return localLookup(id, claimedAs); }
    },
    localLookup,
    quotaLeft,
    async reportId(id, type, claimedAs) {
      const test = localStorage.getItem("ss_test") === "1";
      if (!test && quotaLeft() <= 0) return { ok: false, limited: true, message: LIMIT_MSG };
      const body = { id, type, claimedAs: claimedAs || "", deviceId: deviceId(), city: localStorage.getItem("ss_city") || "" };
      if (test) {
        try { const r = await call("POST", "/report", { ...body, test: true }, { "x-test-mode": "true" }); return { ok: true, test: true, result: r }; }
        catch { return { ok: true, test: true, result: localLookup(id, claimedAs) }; }
      }
      try {
        const r = await call("POST", "/report", body);
        useQuota(); r.where = "cloud"; return { ok: true, where: "cloud", result: r };
      } catch (e) {
        if (e && e.client) {
          if (e.data && e.data.error === "rate_limited") return { ok: false, limited: true, message: e.data.message || LIMIT_MSG };
          return { ok: false, message: (e.data && e.data.error) || "Could not report this." };
        }
        const n = IdIntel.normalize(id);
        useQuota();
        if (n) writeJ(MYIDS, [...readJ(MYIDS), { key: n.kind + ":" + n.value, type, at: new Date().toISOString() }].slice(-50));
        writeJ(IDQ, [...readJ(IDQ), body]);
        return { ok: true, where: "device", result: localLookup(id, claimedAs) };
      }
    },
    async dispute(id, note) {
      const test = localStorage.getItem("ss_test") === "1";
      try {
        const r = await call("POST", "/dispute", { id, note, deviceId: deviceId(), test }, test ? { "x-test-mode": "true" } : {});
        return { ok: true, message: r.message || "Dispute recorded." };
      } catch (e) {
        if (e && e.client) return { ok: false, message: (e.data && (e.data.message || e.data.error)) || "Could not send the dispute." };
        return { ok: false, offline: true, message: "Disputes need internet. Please try again when you're online." };
      }
    },
    async explain(text, lang) {
      if (!cfg.explainEnabled) return null;
      try { const r = await call("POST", "/explain", { text, lang }); return r && r.text; } catch { return null; }
    },
  };
})();
