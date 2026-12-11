/* ScamShield UI — vanilla JS, hash router, no build step. */
(function () {
  const canon = location.origin + location.pathname.replace(/[^/]*$/, "");
  const canonUrl = canon.endsWith("/") ? canon : canon + "/";
  const canonLink = document.getElementById("canonical");
  if (canonLink) canonLink.setAttribute("href", canonUrl);
  const ogUrl = document.querySelector('meta[property="og:url"]');
  if (ogUrl) ogUrl.setAttribute("content", canonUrl);
  const $ = (s, el = document) => el.querySelector(s);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const LANGS = ["en", "hi", "kn", "ta"];
  let lang = LANGS.includes(localStorage.getItem("ss_lang")) ? localStorage.getItem("ss_lang") : "en";
  let simple = localStorage.getItem("ss_simple") === "1";
  const pick = (o) => (o && (o[lang] || o.en)) || "";
  const LOCALE = { en: "en-IN", hi: "hi-IN", kn: "kn-IN", ta: "ta-IN" };
  const t = (k) => (I18N[lang] && I18N[lang][k]) || I18N.en[k] || k;
  const CITIES = ["Bengaluru", "Hyderabad", "Delhi", "Mumbai", "Pune", "Chennai", "Kolkata", "Jaipur", "Lucknow", "Patna", "Ahmedabad", "Kochi", "Indore", "Bhubaneswar", "Guwahati"];
  const CHANNELS = ["sms", "whatsapp", "call", "link", "email", "other"];

  const state = { text: "", analyzed: "", result: null, busy: false, reportOpen: false, reportMsg: "", reportKey: "", stats: null, ai: "", lookup: null, ocr: "", card: null, qrOn: false, qrStream: null, qrTimer: 0 };
  const testOn = () => localStorage.getItem("ss_test") === "1";

  /* ---------- Explainability: highlight the exact triggering words ---------- */
  function highlighted(text, signals) {
    // split the message at every span boundary; each piece knows which rules cover it
    const sp = signals.filter((s) => s.span && s.span[1] > s.span[0] && s.span[0] < text.length);
    const cuts = [...new Set([0, text.length, ...sp.flatMap((s) => [s.span[0], Math.min(text.length, s.span[1])])])].sort((a, b) => a - b);
    let out = "", n = 0;
    for (let i = 0; i < cuts.length - 1; i++) {
      const a = cuts[i], b = cuts[i + 1], piece = text.slice(a, b);
      const sigs = sp.filter((s) => s.span[0] <= a && s.span[1] >= b);
      if (!sigs.length || !piece.trim()) { out += esc(piece); continue; }
      const tip = sigs.map((s) => "+" + s.weight + " " + pick(s)).join("\n");
      const w = Math.min(3, Math.ceil(Math.max(...sigs.map((s) => s.weight)) / 15));
      out += `<mark class="hl w${w}" tabindex="0" data-tip="${esc(tip)}" title="${esc(tip)}" data-hl="${n++}">${esc(piece)}</mark>`;
    }
    return out;
  }

  /* ---------- Voice readout (browser speechSynthesis, free, on-device) ---------- */
  function speakText(r) {
    const reasons = r.signals.slice(0, 2).map((s) => pick(s)).join(" ");
    return [t("v_" + r.verdict) + ".", t("vs_" + r.verdict), reasons, r.verdict !== "safe" ? t("alertFoot") : ""].join(" ");
  }
  function speak(r) {
    if (!("speechSynthesis" in window) || !r) return false;
    window.speechSynthesis.cancel();
    const u = new SpeechSynthesisUtterance(speakText(r));
    u.lang = LOCALE[lang]; u.rate = simple ? 0.85 : 0.95;
    const v = (window.speechSynthesis.getVoices() || []).find((x) => x.lang && x.lang.toLowerCase().startsWith(lang));
    if (v) u.voice = v;
    window.speechSynthesis.speak(u);
    return true;
  }

  /* ---------- Shareable scam-alert card (canvas -> PNG, no server) ---------- */
  function wrap(ctx, text, x, y, maxW, lh, maxLines) {
    const words = String(text).split(/\s+/); let line = "", n = 0;
    for (const w of words) {
      const test = line ? line + " " + w : w;
      if (ctx.measureText(test).width > maxW && line) { ctx.fillText(line, x, y); y += lh; line = w; if (++n >= maxLines - 1) break; } else line = test;
    }
    if (line) { ctx.fillText(line, x, y); y += lh; }
    return y;
  }
  function alertCard(r) {
    const c = document.createElement("canvas"); c.width = 1080; c.height = 1080;
    const ctx = c.getContext("2d"); const F = '"Noto Sans","Noto Sans Devanagari","Noto Sans Kannada","Noto Sans Tamil",system-ui,sans-serif';
    const g = ctx.createLinearGradient(0, 0, 0, 1080); g.addColorStop(0, r.verdict === "safe" ? "#166534" : "#b91c1c"); g.addColorStop(1, "#0f172a");
    ctx.fillStyle = g; ctx.fillRect(0, 0, 1080, 1080);
    const head = r.verdict === "safe" ? t("v_safe") : t("protectHead");
    ctx.fillStyle = "#fff"; ctx.font = "800 72px " + F; ctx.fillText((r.verdict === "safe" ? "✅ " : "⚠️ ") + head, 70, 140);
    ctx.font = "700 48px " + F; ctx.fillStyle = "#fff"; ctx.fillText(t("v_" + r.verdict) + " · " + r.score + "/100", 70, 220);
    if (r.scamType) { ctx.fillStyle = "#fff"; ctx.font = "600 40px " + F; ctx.fillText(t("t_" + r.scamType), 70, 280); }
    const trick = r.anatomy && r.anatomy.tricks && r.anatomy.tricks.find((x) => x.decoded);
    const spoof = r.anatomy && r.anatomy.domains && r.anatomy.domains[0];
    ctx.font = "400 34px " + F; ctx.fillStyle = "#f1f5f9"; let y = 360;
    if (trick) { y = wrap(ctx, (trick.original || "") + " → " + trick.decoded, 70, y, 940, 46, 2) + 8; }
    if (spoof) { y = wrap(ctx, spoof.brand + " is only the subdomain. Real site: " + spoof.root, 70, y, 940, 46, 2) + 8; }
    for (const s of r.signals.slice(0, 3)) { y = wrap(ctx, "• " + pick(s), 70, y, 940, 50, 3) + 18; }
    ctx.fillStyle = "#fff"; ctx.fillRect(70, 860, 940, 4);
    ctx.font = "700 40px " + F; wrap(ctx, t("alertFoot"), 70, 930, 940, 50, 2);
    ctx.font = "400 30px " + F; ctx.fillStyle = "#cbd5e1"; ctx.fillText("🛡️ " + t("checkedWith") + " · " + location.host, 70, 1040);
    return c;
  }
  const appLink = () => location.origin + location.pathname;
  const TRICK_LABEL = { spaced_letters: "anatomySpaced", leet: "anatomyLeet", spaced_url: "anatomyUrl", dotted: "anatomyDots", zero_width: "anatomyZero" };
  function anatomyBlock(r) {
    const tricks = (r.anatomy && r.anatomy.tricks) || [];
    const domains = (r.anatomy && r.anatomy.domains) || [];
    if (!tricks.length && !domains.length) return "";
    const rows = tricks.map((tr) => `<p class="trick"><span>${esc(t(TRICK_LABEL[tr.kind] || "anatomyTitle"))}</span>${tr.original ? `<code>${esc(tr.original)}</code>` : ""}<span aria-hidden="true">→</span><b class="decoded">${esc(tr.decoded || "removed")}</b></p>`).join("");
    const doms = domains.map((d) => `<p class="trick"><span class="domain-split"><span class="brand">${esc(d.host.slice(0, Math.max(0, d.host.length - d.root.length - 1)))}</span>.<span class="root">${esc(d.root)}</span></span></p><p class="muted">${esc(t("anatomySpoof"))}</p>`).join("");
    return `<section class="anatomy"><h3>${esc(t("anatomyTitle"))}</h3>${rows}${doms}</section>`;
  }
  function upiBlock(r) {
    const rows = r.upi || [];
    if (!rows.length) return "";
    const hot = rows.some((p) => p.flags && p.flags.length);
    const body = rows.map((p) => `<p class="upi-row">${p.pn ? `<span><b>${esc(t("upiPayee"))}</b> ${esc(p.pn)}</span> ` : ""}${p.pa ? `<span><b>${esc(t("upiVpa"))}</b> ${esc(p.pa)}</span> ` : ""}${p.am ? `<span><b>${esc(t("upiAmount"))}</b> ₹${esc(p.am)}</span> ` : ""}${p.tn ? `<span><b>${esc(t("upiNote"))}</b> ${esc(p.tn)}</span>` : ""}</p>`).join("");
    return `<section class="upi-box ${hot ? "" : "upi-safe"}"><h3>${esc(t("upiTitle"))}</h3>${body}<p>${esc(t("upiPin"))}</p></section>`;
  }
  function stopQr() {
    if (state.qrTimer) cancelAnimationFrame(state.qrTimer);
    state.qrTimer = 0; state.qrOn = false;
    if (state.qrStream) { state.qrStream.getTracks().forEach((tr) => tr.stop()); state.qrStream = null; }
  }

  /* ---------- Check screen ---------- */
  function verdictCard(r) {
    const v = r.verdict;
    const icon = v === "scam" ? "🚨" : v === "suspicious" ? "⚠️" : "✅";
    return `
    <section class="result v-${v}" aria-live="polite">
      <div class="verdict-head">
        <span class="v-icon">${icon}</span>
        <div><h2>${esc(t("v_" + v))}</h2><p>${esc(t("vs_" + v))}</p></div>
      </div>
      <div class="meter" role="meter" aria-valuenow="${r.score}" aria-valuemin="0" aria-valuemax="100" aria-label="${esc(t("riskScore"))}">
        <div class="meter-fill" style="width:${Math.max(4, r.score)}%"></div>
      </div>
      <p class="meter-label">${esc(t("riskScore"))}: <b>${r.score}/100</b>${r.scamType ? ` · ${esc(t("t_" + r.scamType))}` : ""}</p>
      ${r.verdict !== "safe" && r.signals.length ? `<h3>${esc(t("why"))}</h3>
      <ul class="signals">${r.signals.map((s) => `<li><span class="w">+${s.weight}</span><div>${esc(pick(s))}${s.match ? `<q>${esc(s.match)}</q>` : ""}</div></li>`).join("")}</ul>` : ""}
      ${anatomyBlock(r)}
      ${upiBlock(r)}
      ${r.verdict !== "safe" && state.analyzed && r.signals.some((s) => s.span) ? `<h3>🔎 ${esc(t("hlTitle"))}</h3><div class="hl-msg" id="hlMsg">${highlighted(state.analyzed, r.signals)}</div><p class="hl-tip" id="hlTip" hidden></p>` : ""}
      ${r.idReports && r.idReports.length ? `<h3>📇 ${esc(t("idsTitle"))}</h3><ul class="ids">${r.idReports.map((x) => `<li class="${x.reports ? "id-hot" : ""}"><b>${x.kind === "upi" ? "UPI" : "📞"} ${esc(x.masked)}</b><span>${x.reports ? "🚩 " + esc(t("reportedTimes").replace("{n}", x.reports)) : esc(t("notReported"))}</span></li>`).join("")}</ul>` : ""}
      <h3>${esc(t("whatNow"))}</h3>
      <ol class="advice">${r.advice.map((a) => `<li>${esc(pick(a))}</li>`).join("")}</ol>
      <div class="actions">
        ${v !== "safe" ? `<button class="btn btn-danger" id="openReport">🚩 ${esc(t("reportBtn"))}</button>` : ""}
        <button class="btn btn-wa" id="shareResult">💬 ${esc(t("warnFamily"))}</button>
        <button class="btn btn-ghost" id="speakBtn">🔊 ${esc(t("readAloud"))}</button>
        <button class="btn btn-ghost" id="alertCardBtn">🖼️ ${esc(t("alertCard"))}</button>
        ${(window.SS_CONFIG || {}).explainEnabled ? `<button class="btn btn-ghost" id="aiBtn">✨ ${esc(t("explainMore"))}</button>` : ""}
      </div>
      ${state.ai ? `<div class="ai-box">${esc(state.ai).replace(/\n/g, "<br>")}<small>${esc(t("aiNote"))}</small></div>` : ""}
      <p class="where">${r.where === "cloud" ? "☁️ " + esc(t("checkedCloud")) : "📱 " + esc(t("checkedDevice"))} · engine ${esc(r.engine)}</p>
      ${state.card ? `<div class="alert-card" id="alertCardBox"><p class="muted">${esc(t("alertCardSub"))}</p><img id="alertCardImg" alt="${esc(t("alertCard"))}" src="${state.card}"/>
        <div class="actions"><button class="btn btn-wa" id="shareCard">💬 ${esc(t("shareCard"))}</button><a class="btn btn-ghost" id="downloadCard" href="${state.card}" download="scamshield-alert.png">⬇️ ${esc(t("download"))}</a></div></div>` : ""}
      ${v !== "safe" ? authPanel(r) : ""}
      ${state.reportOpen ? reportForm(r) : ""}
      ${state.reportMsg ? `<p class="ok-msg">✅ ${esc(state.reportMsg)}</p>` : ""}
    </section>`;
  }

  function authPanel(r) {
    const summary = Detector.complaintSummary(state.analyzed || state.text, r);
    return `<div class="auth" id="authPanel"><h3>🚨 ${esc(t("authTitle"))}</h3><p class="muted">${esc(t("authSub"))}</p>
      <ol class="emergency"><li>${esc(t("emergency1"))}</li><li>${esc(t("emergency2"))}</li><li>${esc(t("emergency3"))}</li></ol>
      <div class="actions"><a class="btn btn-danger" id="call1930" href="tel:1930">📞 ${esc(t("call1930"))}</a>
      <a class="btn btn-primary" id="openPortal" href="https://cybercrime.gov.in/" target="_blank" rel="noopener">🌐 ${esc(t("openPortal"))}</a></div>
      <label class="small">${esc(t("complaintTitle"))}<textarea id="complaintText" rows="8">${esc(summary)}</textarea></label>
      <button class="btn btn-ghost block" id="copyComplaint">📋 ${esc(t("copySummary"))}</button></div>`;
  }

  function reportForm(r) {
    const types = Detector.SCAM_TYPES;
    const saved = localStorage.getItem("ss_city") || "Bengaluru";
    return `<form class="report" id="reportForm">
      <h3>🚩 ${esc(t("reportTitle"))}</h3><p class="muted">${esc(t("reportSub"))}</p>
      <label>${esc(t("type"))}<select name="type">${types.map((x) => `<option value="${x}" ${x === r.scamType ? "selected" : ""}>${esc(t("t_" + x))}</option>`).join("")}</select></label>
      <label>${esc(t("city"))}<input name="city" list="cityList" value="${esc(saved)}" maxlength="40" required/>
        <datalist id="cityList">${CITIES.map((c) => `<option value="${c}">`).join("")}</datalist></label>
      <label>${esc(t("channel"))}<select name="channel">${CHANNELS.map((c) => `<option value="${c}">${esc(t("ch_" + c))}</option>`).join("")}</select></label>
      ${r.ids && r.ids.length ? `<label class="chk"><input type="checkbox" name="countIds" checked/> ${esc(t("countIds"))}</label>` : ""}
      <button class="btn btn-danger block" type="submit">${esc(t("submit"))}</button>
    </form>`;
  }

  function viewCheck() {
    return `
    <section class="hero">
      <h1>🛡️ ${esc(t("heroTitle"))}</h1>
      <p class="lead">${esc(t("heroSub"))}</p>
      <div class="input-card">
        <textarea id="msg" rows="5" maxlength="4000" placeholder="${esc(t("placeholder"))}" aria-label="${esc(t("placeholder"))}">${esc(state.text)}</textarea>
        <div class="input-row">
          <button class="btn btn-ghost sm" id="pasteBtn" type="button">📋 ${esc(t("paste"))}</button>
          <button class="btn btn-ghost sm" id="clearBtn" type="button">${esc(t("clear"))}</button>
          <label class="btn btn-ghost sm" id="ocrLabel">🖼️ ${esc(t("ocrBtn"))}<input type="file" id="ocrFile" accept="image/*" hidden /></label>
          <button class="btn btn-ghost sm" id="qrBtn" type="button">📷 ${esc(state.qrOn ? t("qrStop") : t("qrBtn"))}</button>
          <button class="btn btn-primary" id="checkBtn" type="button" ${state.busy ? "disabled" : ""}>${esc(state.busy ? t("checking") : t("check"))} →</button>
        </div>
      </div>
      ${state.qrOn ? `<div class="qr-box"><video id="qrVideo" playsinline muted></video></div>` : ""}
      ${state.ocr ? `<p class="ocr-status" id="ocrStatus">${esc(state.ocr)}</p>` : ""}
      <p class="muted small">${esc(t("tryExample"))}</p>
      <div class="chips">${Object.keys(EXAMPLES).map((k) => `<button class="chip-btn" data-ex="${k}">${esc(t(k))}</button>`).join("")}</div>
    </section>
    ${state.result ? verdictCard(state.result) : ""}
    <section class="card lookup"><h2>📇 ${esc(t("lookupTitle"))}</h2><p class="muted small">${esc(t("lookupSub"))}</p>
      <form id="lookupForm" class="lookup-row"><input id="lookupId" name="q" inputmode="text" autocomplete="off" placeholder="${esc(t("lookupPh"))}" maxlength="80"/><button class="btn btn-primary sm" type="submit">${esc(t("lookupBtn"))}</button></form>
      ${state.lookup ? `<p class="lookup-res ${state.lookup.reports ? "id-hot" : ""}" id="lookupRes">${esc(state.lookup.msg)}</p>` : ""}</section>
    <section class="rules"><h2>🟢 ${esc(t("rulesTitle"))}</h2><ol>${["r1", "r2", "r3", "r4", "r5"].map((k) => `<li>${esc(t(k))}</li>`).join("")}</ol></section>
    <a class="sos" href="tel:1930">📞 ${esc(t("helpCall"))} — ${esc(lang === "hi" ? "पैसे गए? तुरंत कॉल करें" : "lost money? call now")}</a>
    <p class="disclaimer">${esc(t("disclaimer"))}</p>`;
  }

  /* ---------- Trends / scam map ---------- */
  const INDIA = [[68.2,23.7],[70.1,22.3],[70.0,20.9],[72.8,19.0],[73.4,16.0],[74.8,12.9],[76.3,9.5],[77.5,8.1],[78.2,8.9],[79.8,10.3],[80.3,13.1],[80.1,15.5],[82.3,16.6],[84.8,19.3],[86.9,20.8],[87.9,21.7],[88.9,21.6],[88.7,24.3],[88.1,24.9],[88.4,25.6],[89.8,25.9],[92.4,25.1],[91.7,24.0],[92.3,23.0],[92.6,21.9],[93.3,23.9],[94.2,23.9],[94.6,25.6],[95.2,26.6],[97.2,27.8],[96.6,28.8],[95.4,29.1],[94.2,29.3],[92.5,27.9],[91.6,27.8],[89.8,26.7],[88.8,27.4],[88.2,28.1],[88.0,26.5],[86.0,26.6],[84.0,27.4],[81.0,28.9],[80.1,28.8],[79.0,30.5],[78.8,31.2],[78.4,32.6],[79.5,33.0],[78.0,35.5],[77.0,35.6],[75.0,36.9],[74.5,37.0],[73.7,34.4],[74.4,32.8],[74.6,31.0],[73.9,29.9],[72.0,28.1],[70.3,27.9],[69.5,26.6],[70.0,25.4],[68.8,24.3]];
  const P = (lon, lat) => [((lon - 67.5) * 10).toFixed(1), ((37.8 - lat) * 10).toFixed(1)];

  function mapSvg(cities) {
    const max = Math.max(1, ...cities.map((c) => c.count));
    const poly = INDIA.map(([a, b]) => P(a, b).join(",")).join(" ");
    const bubbles = cities.filter((c) => CITY_COORDS[c.city]).map((c) => {
      const [x, y] = P(CITY_COORDS[c.city].lon, CITY_COORDS[c.city].lat);
      const r = 5 + 13 * Math.sqrt(c.count / max);
      return `<g class="city"><circle cx="${x}" cy="${y}" r="${r.toFixed(1)}" class="${c.real ? "b-real" : "b-sample"}"><title>${esc(c.city)}: ${c.count}</title></circle>
        ${c.count >= 3 || c.real ? `<text x="${x}" y="${(y - r - 2).toFixed(1)}" text-anchor="middle">${esc(c.city)} ${c.count}</text>` : ""}</g>`;
    }).join("");
    return `<svg viewBox="0 0 310 310" class="map" role="img" aria-label="Scam reports by city"><polygon points="${poly}" class="india"/>${bubbles}</svg>`;
  }

  function viewTrends() {
    const s = state.stats;
    if (!s) { Api.stats().then((x) => { state.stats = x; render(); }); return `<p class="muted center">…</p>`; }
    const maxT = Math.max(1, ...s.byType.map((x) => x.count));
    const maxD = Math.max(1, ...s.daily.map((x) => x.count));
    return `
    <section>
      <h1 class="page-title">🗺️ ${esc(t("trendsTitle"))}</h1>
      <p class="muted">${esc(t("trendsSub"))}</p>
      <p class="sample-note">🧪 ${esc(t("sampleNote"))} ${esc(t("liveNote"))}</p>
      <div class="kpis"><div><b>${s.total}</b><span>${esc(t("reportsTotal"))}</span></div><div class="k-real"><b>${s.real}</b><span>${esc(t("realReports"))}</span></div><div class="k-sample"><b>${s.sample}</b><span>${esc(t("sampleReports"))}</span></div></div>
      <div class="card">${mapSvg(s.byCity)}</div>
      <div class="card"><h2>${esc(t("topScams"))}</h2>
        ${s.byType.map((x) => `<div class="hbar"><span>${esc(t("t_" + x.type))}</span><div><i style="width:${(x.count / maxT) * 100}%"></i></div><b>${x.count}</b></div>`).join("")}
      </div>
      <div class="card"><h2>${esc(t("last14"))}</h2>
        <div class="spark">${s.daily.map((d) => `<i title="${d.date}: ${d.count}" style="height:${8 + (d.count / maxD) * 72}px"></i>`).join("")}</div>
      </div>
      <div class="card"><h2>${esc(t("byCity"))}</h2>
        <table class="tbl"><tbody>${s.byCity.map((c) => `<tr><td>${esc(c.city)}</td><td>${esc(t("t_" + c.topType))}</td><td><b>${c.count}</b>${c.real ? ` <span class="tag-real">${c.real} ${esc(t("realReports"))}</span>` : ""}</td></tr>`).join("")}</tbody></table>
      </div>
      <div class="card"><h2>${esc(t("recent"))}</h2>
        <ul class="recent">${s.recent.map((r) => `<li><span>${esc(t("t_" + r.type))}</span><small>${esc(r.city)} · ${esc(t("ch_" + r.channel))} · ${new Date(r.createdAt).toLocaleDateString(LOCALE[lang], { day: "numeric", month: "short", timeZone: "Asia/Kolkata" })}</small>${r.sample ? `<em class="tag-sample">${esc(t("sample"))}</em>` : `<em class="tag-real">${esc(t("realReports"))}</em>`}</li>`).join("")}</ul>
      </div>
      <p class="where">${s.where === "cloud" ? "☁️ " + esc(t("online")) : "📱 " + esc(t("offline"))}</p>
    </section>`;
  }

  /* ---------- Family mode ---------- */
  const waLink = (text) => "https://wa.me/?text=" + encodeURIComponent(text);
  function viewFamily() {
    return `
    <section>
      <h1 class="page-title">👨‍👩‍👧 ${esc(t("familyTitle"))}</h1>
      <p class="muted">${esc(t("familySub"))}</p>
      ${FAMILY_CARDS.map((c, i) => `
        <article class="card share-card">
          <div class="share-head"><span class="big-ico">${c.icon}</span><h2>${esc(t("t_" + c.type))}</h2></div>
          <pre class="share-text">${esc(c.text)}</pre>
          <div class="actions">
            <a class="btn btn-wa" href="${waLink(c.text + "\n— via ScamShield")}" target="_blank" rel="noopener">💬 ${esc(t("shareWA"))}</a>
            <button class="btn btn-ghost" data-copy="${i}">📋 ${esc(t("copy"))}</button>
          </div>
        </article>`).join("")}
    </section>`;
  }

  /* ---------- Help ---------- */
  function viewHelp() {
    return `
    <section>
      <h1 class="page-title">🆘 ${esc(t("helpTitle"))}</h1>
      <a class="help-item urgent" href="tel:1930"><b>📞 ${esc(t("helpCall"))}</b><span>${esc(t("helpCallSub"))}</span></a>
      <a class="help-item" href="https://cybercrime.gov.in" target="_blank" rel="noopener"><b>🌐 ${esc(t("helpPortal"))}</b><span>${esc(t("helpPortalSub"))}</span></a>
      <a class="help-item" href="https://sancharsaathi.gov.in/sfc/" target="_blank" rel="noopener"><b>👁️ ${esc(t("helpChakshu"))}</b><span>${esc(t("helpChakshuSub"))}</span></a>
      <div class="help-item"><b>🏦 ${esc(t("helpBank"))}</b><span>${esc(t("helpBankSub"))}</span></div>
      <h2 class="section-title">📊 ${esc(t("factsTitle"))}</h2>
      <div class="facts">${FACTS.map((f) => `<div class="fact"><b>${esc(f.big)}</b><span>${esc(pick(f))}</span><a href="${esc(f.url)}" target="_blank" rel="noopener">${esc(f.src)}</a></div>`).join("")}</div>
      <p class="disclaimer">${esc(t("disclaimer"))}</p>
    </section>`;
  }

  /* ---------- render ---------- */
  function shareTextFor(r) {
    const v = t("v_" + r.verdict);
    const reasons = r.signals.slice(0, 3).map((s) => "• " + pick(s)).join("\n");
    const trick = r.anatomy && r.anatomy.tricks && r.anatomy.tricks.find((x) => x.decoded);
    const spoof = r.anatomy && r.anatomy.domains && r.anatomy.domains[0];
    const extra = [trick ? (trick.original + " → " + trick.decoded) : "", spoof ? (spoof.brand + " subdomain, real site " + spoof.root) : ""].filter(Boolean).join("\n");
    return `⚠️ ${t("protectHead")}\n${t("alertHead")} — ScamShield: "${v}" (${r.score}/100)${r.scamType ? " · " + t("t_" + r.scamType) : ""}\n${reasons}${extra ? "\n" + extra : ""}\n\n${t("alertFoot")}\ncybercrime.gov.in\n${t("checkedWith")}: ${appLink()}`;
  }

  function render() {
    const route = location.hash.replace(/^#\/?/, "").split("/")[0] || "check";
    const app = $("#app");
    app.innerHTML = route === "trends" ? viewTrends() : route === "family" ? viewFamily() : route === "help" ? viewHelp() : viewCheck();
    document.querySelectorAll(".bottomnav a").forEach((a) => a.classList.toggle("active", a.dataset.route === route));
    document.documentElement.lang = lang;
    document.querySelectorAll("[data-i18n]").forEach((el) => (el.textContent = t(el.dataset.i18n)));
    const sel = $("#langSel"); if (sel) sel.value = lang;
    document.body.classList.toggle("simple", simple);
    const sb = $("#simpleBtn"); if (sb) { sb.setAttribute("aria-pressed", String(simple)); sb.title = t("simpleMode"); sb.textContent = simple ? "👓 A+" : "👓"; }
    const tb = $("#testBtn"); if (tb) { const on = testOn(); tb.setAttribute("aria-pressed", String(on)); tb.title = t("testMode"); tb.textContent = on ? "Test ON" : "Test"; }
    const chip = $("#syncChip");
    chip.textContent = Api.online ? "☁️ " + t("online") : "📱 " + t("offline");
    chip.className = "chip " + (Api.online ? "chip-ok" : "chip-muted");
  }

  async function runCheck() {
    const text = ($("#msg") || {}).value || state.text;
    state.text = text;
    if (!text.trim()) { $("#msg").focus(); return; }
    state.busy = true; state.reportOpen = false; state.reportMsg = ""; state.ai = ""; state.card = null; render();
    state.result = await Api.analyze(text); state.analyzed = text.slice(0, 4000);
    if (!state.result.ids) state.result.ids = Detector.extractIds(text).map((n) => ({ kind: n.kind, value: n.value, span: [n.start, n.end] }));
    state.busy = false; render();
    if (simple) speak(state.result);
    const res = $(".result"); if (res) res.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  document.addEventListener("click", async (e) => {
    const el = e.target.closest("button, a"); if (!el) return;
    if (el.id === "testBtn") { localStorage.setItem("ss_test", testOn() ? "0" : "1"); render(); return; }
    if (el.id === "simpleBtn") { simple = !simple; localStorage.setItem("ss_simple", simple ? "1" : "0"); render(); if (simple && state.result) speak(state.result); return; }
    if (el.id === "qrBtn") {
      if (state.qrOn) { stopQr(); render(); return; }
      startQr(); return;
    }
    if (el.id === "speakBtn") { speak(state.result); return; }
    if (el.id === "alertCardBtn") { try { state.card = alertCard(state.result).toDataURL("image/png"); } catch { state.card = null; } render(); const b = $("#alertCardBox"); if (b) b.scrollIntoView({ behavior: "smooth", block: "center" }); return; }
    if (el.id === "shareCard") {
      const txt = shareTextFor(state.result);
      try {
        const blob = await (await fetch(state.card)).blob(); const file = new File([blob], "scamshield-alert.png", { type: "image/png" });
        if (navigator.canShare && navigator.canShare({ files: [file] })) { await navigator.share({ files: [file], text: txt }); return; }
      } catch {}
      window.open(waLink(txt), "_blank", "noopener"); return;
    }
    if (el.id === "copyComplaint") { const ta = $("#complaintText"); try { await navigator.clipboard.writeText(ta.value); } catch { ta.select(); document.execCommand && document.execCommand("copy"); } el.textContent = "✅ " + t("copied"); return; }
    if (el.dataset.ex) { state.text = EXAMPLES[el.dataset.ex]; state.result = null; state.ocr = ""; render(); runCheck(); return; }
    if (el.id === "checkBtn") { runCheck(); return; }
    if (el.id === "clearBtn") { state.text = ""; state.result = null; state.ocr = ""; state.card = null; render(); return; }
    if (el.id === "pasteBtn") { try { state.text = await navigator.clipboard.readText(); render(); } catch { $("#msg").focus(); } return; }
    if (el.id === "openReport") { state.reportOpen = !state.reportOpen; if (state.reportOpen) state.reportKey = (crypto.randomUUID && crypto.randomUUID()) || String(Date.now()); render(); return; }
    if (el.id === "shareResult") {
      const txt = shareTextFor(state.result);
      if (navigator.share) { try { await navigator.share({ text: txt }); return; } catch {} }
      window.open(waLink(txt), "_blank", "noopener"); return;
    }
    if (el.dataset.copy != null) {
      const c = FAMILY_CARDS[Number(el.dataset.copy)];
      try { await navigator.clipboard.writeText(c.text); } catch {}
      el.textContent = "✅ " + t("copied"); setTimeout(render, 1500); return;
    }
    if (el.id === "aiBtn") {
      el.disabled = true; el.textContent = t("explaining");
      state.ai = (await Api.explain(state.text, lang)) || ""; render(); return;
    }
  });

  document.addEventListener("submit", async (e) => {
    if (e.target.id === "lookupForm") {
      e.preventDefault();
      const id = String(new FormData(e.target).get("q") || "").trim();
      const n = Detector.normalizeId(id);
      if (!n) { state.lookup = { msg: t("lookupBad"), reports: 0 }; render(); return; }
      const r = await Api.lookup(n.value);
      state.lookup = !r ? { msg: t("lookupOffline"), reports: 0 } : { reports: r.reports, msg: (r.kind === "upi" ? "UPI " : "📞 ") + r.masked + " — " + (r.reports ? "🚩 " + t("reportedTimes").replace("{n}", r.reports) : t("notReported")) };
      render(); const lv = $("#lookupId"); if (lv) lv.value = id; return;
    }
    if (e.target.id !== "reportForm") return;
    e.preventDefault();
    const f = new FormData(e.target);
    const rep = { type: f.get("type"), city: String(f.get("city")).trim(), channel: f.get("channel"), score: state.result ? state.result.score : 0, clientReportId: state.reportKey || "" };
    if (f.get("countIds") && state.result && state.result.ids) rep.ids = state.result.ids.map((x) => x.value).slice(0, 5);
    localStorage.setItem("ss_city", rep.city);
    const r = await Api.report(rep);
    state.reportOpen = false; state.stats = null;
    state.reportMsg = r.test ? t("testThanks") : r.where === "cloud" ? t("thanks") : t("thanksOffline");
    render();
  });
  document.addEventListener("input", (e) => { if (e.target.id === "msg") state.text = e.target.value; });
  document.addEventListener("change", async (e) => {
    if (e.target.id === "langSel") { lang = LANGS.includes(e.target.value) ? e.target.value : "en"; localStorage.setItem("ss_lang", lang); render(); return; }
    if (e.target.id === "ocrFile" && e.target.files && e.target.files[0]) {
      state.ocr = "⏳ " + t("ocrLoading"); render();
      try { const text = await Ocr.read(e.target.files[0], lang, (p) => { const s = $("#ocrStatus"); if (s) s.textContent = "⏳ " + t("ocrLoading") + " " + Math.round(p * 100) + "%"; });
        if (!text.trim()) throw new Error("empty");
        state.text = text.trim(); state.ocr = "✅ " + state.text.slice(0, 60) + (state.text.length > 60 ? "…" : ""); state.result = null; render(); runCheck();
      } catch { state.ocr = "⚠️ " + t("ocrFail"); render(); }
    }
  });
  // tap a highlight -> show its reason (tooltips don't work on touch screens)
  document.addEventListener("focusin", (e) => { const m = e.target.closest && e.target.closest("mark.hl"); const tip = $("#hlTip"); if (m && tip) { tip.textContent = m.dataset.tip; tip.hidden = false; } });
  document.addEventListener("keydown", (e) => { if (e.target.id === "msg" && e.key === "Enter" && (e.ctrlKey || e.metaKey)) runCheck(); });

  async function startQr() {
    stopQr();
    if (!("BarcodeDetector" in window) || !navigator.mediaDevices) { state.ocr = t("qrUnsupported"); render(); return; }
    try { state.qrStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } }); }
    catch { state.ocr = t("qrDenied"); render(); return; }
    state.qrOn = true; state.ocr = ""; render();
    const video = $("#qrVideo");
    if (!video || !state.qrStream) return;
    video.srcObject = state.qrStream;
    try { await video.play(); } catch { stopQr(); state.ocr = t("qrDenied"); render(); return; }
    let detector;
    try { detector = new window.BarcodeDetector({ formats: ["qr_code"] }); }
    catch { stopQr(); state.ocr = t("qrUnsupported"); render(); return; }
    const tick = async () => {
      if (!state.qrOn) return;
      try {
        const codes = await detector.detect(video);
        const value = codes && codes[0] && codes[0].rawValue;
        if (value) { stopQr(); state.text = value; render(); runCheck(); return; }
      } catch {}
      if (state.qrOn) state.qrTimer = requestAnimationFrame(tick);
    };
    state.qrTimer = requestAnimationFrame(tick);
  }
  window.addEventListener("hashchange", () => { stopQr(); if (location.hash.includes("trends")) state.stats = null; render(); window.scrollTo(0, 0); });
  Api.onStatus(render);
  render();
  Api.ping();
})();
