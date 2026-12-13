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
  const ico = (d) => `<svg class="ico" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;
  const ICON = {
    shield: '<path d="M12 3.5 19 6v5.5c0 4.2-2.9 7.1-7 8.5-4.1-1.4-7-4.3-7-8.5V6l7-2.5z"/>',
    check: '<path d="M5 12.5 9.2 16.7 19 7"/>',
    paste: '<rect x="8" y="3.5" width="10" height="6" rx="1"/><path d="M8 6H6.5A1.5 1.5 0 0 0 5 7.5v12A1.5 1.5 0 0 0 6.5 21h9A1.5 1.5 0 0 0 17 19.5V18"/><rect x="8" y="8" width="11" height="13" rx="1.5"/>',
    image: '<rect x="4" y="5" width="16" height="14" rx="1.5"/><circle cx="9" cy="10" r="1.3"/><path d="m4 16 4.2-3.2L13 16l2-1.8L20 17"/>',
    camera: '<path d="M4 8h3.2L9 6h6l1.8 2H20v11H4V8z"/><circle cx="12" cy="13.5" r="3"/>',
    mic: '<rect x="9" y="3" width="6" height="11" rx="3"/><path d="M6 11a6 6 0 0 0 12 0M12 17v3.5"/>',
    copy: '<rect x="8" y="8" width="11" height="12" rx="1.5"/><path d="M15 8V5.5A1.5 1.5 0 0 0 13.5 4h-7A1.5 1.5 0 0 0 5 5.5v11A1.5 1.5 0 0 0 6.5 18H8"/>',
    phone: '<path d="M8 3.5h2.2l1 2.6-1.7 1a12 12 0 0 0 5.4 5.4l1-1.7 2.6 1V18a1.5 1.5 0 0 1-1.6 1.5A14.5 14.5 0 0 1 4.5 7 1.5 1.5 0 0 1 6 5.5h2z"/>',
    alert: '<path d="M12 4 20.5 19h-17L12 4z"/><path d="M12 10v4.2M12 16.8h.01"/>',
    flag: '<path d="M6 4v16"/><path d="M6 5h11l-2.2 3.2L17 11.5H6"/>',
    download: '<path d="M12 4v11"/><path d="m8 11 4 4 4-4M5 19h14"/>',
    share: '<circle cx="6" cy="12" r="2"/><circle cx="17" cy="7" r="2"/><circle cx="17" cy="17" r="2"/><path d="m8 11.2 7-3.2M8 12.8l7 3.2"/>',
    search: '<circle cx="11" cy="11" r="6"/><path d="m16 16 4 4"/>',
    users: '<circle cx="9" cy="8" r="2.4"/><path d="M4.5 18.5c.5-2.6 2.4-4 4.5-4s4 1.4 4.5 4"/><circle cx="16.5" cy="9" r="1.8"/><path d="M16 14.6c1.5.2 2.8 1 3.4 2.4"/>',
    map: '<path d="m9 4-5 2v14l5-2 6 2 5-2V4l-5 2-6-2z"/><path d="M9 4v14M15 6v14"/>',
    help: '<circle cx="12" cy="12" r="8"/><path d="M9.6 9.5a2.4 2.4 0 1 1 3.3 2.2c-.8.4-1.4.9-1.4 1.8V14.2"/><path d="M12 17h.01"/>',
    globe: '<circle cx="12" cy="12" r="8"/><path d="M4 12h16M12 4a14 14 0 0 1 0 16M12 4a14 14 0 0 0 0 16"/>',
    eye: '<path d="M2.5 12S6.2 6.5 12 6.5 21.5 12 21.5 12 17.8 17.5 12 17.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="2.4"/>',
    bank: '<path d="M4 10h16M6 10v7M10 10v7M14 10v7M18 10v7M3 17h18M12 3.5 20.5 8h-17L12 3.5z"/>',
    chart: '<path d="M4 19V5M4 19h16"/><path d="M8 16v-4M12 16V8M16 16v-6"/>',
  };
  const LANGS = ["en", "hi", "kn", "ta"];
  let lang = LANGS.includes(localStorage.getItem("ss_lang")) ? localStorage.getItem("ss_lang") : "en";
  let simple = localStorage.getItem("ss_simple") === "1";
  const pick = (o) => (o && (o[lang] || o.en)) || "";
  const LOCALE = { en: "en-IN", hi: "hi-IN", kn: "kn-IN", ta: "ta-IN" };
  const t = (k) => (I18N[lang] && I18N[lang][k]) || I18N.en[k] || k;
  const CITIES = ["Bengaluru", "Hyderabad", "Delhi", "Mumbai", "Pune", "Chennai", "Kolkata", "Jaipur", "Lucknow", "Patna", "Ahmedabad", "Kochi", "Indore", "Bhubaneswar", "Guwahati"];
  const CHANNELS = ["sms", "whatsapp", "call", "link", "email", "other"];

  const state = { text: "", analyzed: "", result: null, busy: false, reportOpen: false, reportMsg: "", reportKey: "", stats: null, ai: "", lookup: null, lkInput: "", claimedAs: "", lkBusy: false, ocr: "", card: null, cardBlob: null, qrOn: false, qrStream: null, qrTimer: 0 };
  let checkGen = 0;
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
    try {
      const synth = window.speechSynthesis;
      if (!synth || typeof window.SpeechSynthesisUtterance !== "function" || !r) return false;
      synth.cancel();
      const u = new SpeechSynthesisUtterance(speakText(r));
      u.lang = LOCALE[lang]; u.rate = simple ? 0.85 : 0.95;
      u.onerror = () => {};
      let voices = [];
      try { voices = synth.getVoices() || []; } catch { voices = []; }
      const v = voices.find((x) => x.lang && x.lang.toLowerCase().startsWith(lang));
      if (v) u.voice = v;
      synth.speak(u);
      if (synth.paused) synth.resume();
      return true;
    } catch { return false; }
  }

  /* ---------- Shareable scam-alert card (canvas -> PNG, no server) ---------- */
  function linesOf(ctx, text, maxW) {
    const out = [];
    const words = String(text || "").split(/\s+/).filter(Boolean);
    let line = "";
    const push = (s) => { if (s) out.push(s); };
    for (let word of words) {
      while (word && ctx.measureText(word).width > maxW && word.length > 1) {
        if (line) { push(line); line = ""; }
        let cut = word.length - 1;
        while (cut > 1 && ctx.measureText(word.slice(0, cut)).width > maxW) cut--;
        push(word.slice(0, cut));
        word = word.slice(cut);
      }
      const test = line ? line + " " + word : word;
      if (line && ctx.measureText(test).width > maxW) { push(line); line = word; }
      else line = test;
    }
    push(line);
    return out;
  }
  function alertCard(r) {
    const c = document.createElement("canvas"); c.width = 1080; c.height = 1080;
    const ctx = c.getContext("2d"); const F = 'system-ui,"Segoe UI",Roboto,sans-serif';
    ctx.fillStyle = "#F5F7FA"; ctx.fillRect(0, 0, 1080, 1080);
    ctx.fillStyle = "#FF9933"; ctx.fillRect(0, 0, 360, 14);
    ctx.fillStyle = "#FFFFFF"; ctx.fillRect(360, 0, 360, 14);
    ctx.fillStyle = "#138808"; ctx.fillRect(720, 0, 360, 14);
    ctx.fillStyle = "#0B1F4D"; ctx.fillRect(0, 14, 1080, 250);
    ctx.strokeStyle = "#fff"; ctx.lineWidth = 5; ctx.lineJoin = "round";
    ctx.beginPath(); ctx.moveTo(86, 58); ctx.lineTo(118, 70); ctx.lineTo(118, 98); ctx.lineTo(86, 118); ctx.lineTo(54, 98); ctx.lineTo(54, 70); ctx.closePath(); ctx.stroke();
    ctx.fillStyle = "#fff"; ctx.font = "700 22px " + F; ctx.fillText("SCAMSHIELD", 138, 96);
    const head = r.verdict === "safe" ? t("v_safe") : t("protectHead");
    ctx.font = "700 56px " + F; ctx.fillText(head, 70, 170);
    ctx.font = "650 32px " + F; ctx.fillText(t("v_" + r.verdict) + "  ·  " + r.score + "/100", 70, 222);
    const blocks = [];
    if (r.scamType) blocks.push(t("t_" + r.scamType));
    const trick = r.anatomy && r.anatomy.tricks && r.anatomy.tricks.find((x) => x.decoded);
    const spoof = r.anatomy && r.anatomy.domains && r.anatomy.domains[0];
    if (trick) blocks.push((trick.original || "") + " → " + trick.decoded);
    if (spoof) blocks.push(spoof.brand + " is only the subdomain. Real site: " + spoof.root);
    for (const s of r.signals.slice(0, 4)) blocks.push(pick(s));
    let size = 30;
    let lines = [];
    let lh = 40;
    while (size >= 20) {
      ctx.font = "450 " + size + "px " + F;
      lh = Math.round(size * 1.38);
      lines = [];
      for (const block of blocks) { lines.push(...linesOf(ctx, block, 940)); lines.push(""); }
      if (320 + lines.length * lh < 960) break;
      size -= 2;
    }
    ctx.fillStyle = "#141413"; ctx.font = "450 " + size + "px " + F;
    let y = 330;
    for (const line of lines) { if (line) ctx.fillText(line, 70, y); y += lh; }
    ctx.strokeStyle = "#E6EAF0"; ctx.lineWidth = 2; ctx.beginPath(); ctx.moveTo(70, 980); ctx.lineTo(1010, 980); ctx.stroke();
    ctx.fillStyle = "#0B1F4D"; ctx.font = "650 26px " + F;
    ctx.fillText(t("alertFoot"), 70, 1048);
    return c;
  }
  function savePng(data) {
    if (!data) return false;
    const url = data instanceof Blob ? URL.createObjectURL(data) : data;
    const a = document.createElement("a");
    a.href = url;
    a.download = "scamshield-alert.png";
    document.body.appendChild(a);
    a.click();
    a.remove();
    if (data instanceof Blob) setTimeout(() => URL.revokeObjectURL(url), 1500);
    return true;
  }
  async function copyText(text) {
    const value = String(text || "");
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(value);
        return true;
      }
    } catch { /* fall through to a selected textarea */ }
    try {
      const ta = document.createElement("textarea");
      ta.value = value;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.top = "0";
      ta.style.left = "0";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      ta.setSelectionRange(0, value.length);
      const ok = document.execCommand && document.execCommand("copy");
      ta.remove();
      return !!ok;
    } catch { return false; }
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

  /* ---------- Number / UPI / SMS-sender intelligence (Lookup + message IDs) ---------- */
  const LK = {
    en: { claimQ: "Who did they say they were?", c_bank: "Bank / RBI", c_govt: "Govt / Police", c_delivery: "Delivery / Telecom", c_other: "Someone else",
      reportQ: "Did this {noun} try to scam you? Report it", pickType: "Pick what they tried — one tap sends the report:", dispute: "This is my number, I'm not a scammer", disputeUpi: "This is my UPI ID, I'm not a scammer",
      disputeSub: "Tell us briefly why (optional). We never ask for your name or documents.", disputeSend: "Send dispute", alsoCheck: "Also check on official portals:",
      inMsg: "Numbers & UPI IDs in this message", reportedThanks: "Thank you — report saved. Reports from 3 or more different people mark a number as 'Known scam'.",
      reportedOffline: "Saved on this phone — it will be sent when you're back online.", reportedTest: "Test mode: report not stored.", warnSigns: "Warning signs",
      cloudChecked: "Checked with ScamShield Cloud · reports + on-device checks", deviceChecked: "Offline: on-device checks + sample data (community reports need internet)",
      n_phone: "number", n_upi: "UPI ID", n_sms: "sender", b_phone: "Phone number", b_foreign: "Foreign number", b_upi: "UPI ID", b_upi_link: "UPI QR link", b_sms: "SMS sender", pasteFail: "Paste blocked — long-press the box and choose Paste." },
    hi: { claimQ: "उन्होंने खुद को कौन बताया?", c_bank: "बैंक / RBI", c_govt: "सरकार / पुलिस", c_delivery: "डिलीवरी / टेलीकॉम", c_other: "कोई और",
      reportQ: "क्या इस {noun} ने आपको ठगने की कोशिश की? रिपोर्ट करें", pickType: "क्या कोशिश की — एक टैप में रिपोर्ट:", dispute: "यह मेरा नंबर है, मैं ठग नहीं हूँ",
      disputeSub: "संक्षेप में कारण बताएं (वैकल्पिक)। हम नाम या दस्तावेज़ नहीं माँगते।", disputeSend: "आपत्ति भेजें", alsoCheck: "सरकारी पोर्टल पर भी जाँचें:",
      inMsg: "इस मैसेज के नंबर और UPI ID", warnSigns: "चेतावनी संकेत", n_phone: "नंबर", n_upi: "UPI ID", n_sms: "सेंडर" },
  };
  const lk = (k) => (LK[lang] && LK[lang][k]) || LK.en[k] || k;
  const LV_ICON = { red: ICON.alert, amber: ICON.alert, grey: ICON.help };
  const BADGE_ICON = {
    phone: ICON.phone,
    upi: '<rect x="3.5" y="6" width="17" height="12" rx="1.8"/><path d="M3.5 10h17M7 14.5h4"/>',
    upi_link: '<path d="M10 14a3.5 3.5 0 0 0 5 0l3-3a3.5 3.5 0 0 0-5-5l-1 1"/><path d="M14 10a3.5 3.5 0 0 0-5 0l-3 3a3.5 3.5 0 0 0 5 5l1-1"/>',
    sms: '<path d="M4 5.5h16v10H9l-4 3.5v-3.5H4z"/><path d="M8 9.5h8M8 12h5"/>',
  };
  function badgeHtml(value) {
    const n = window.IdIntel && IdIntel.normalize(value);
    if (!n) return "";
    const b = IdIntel.badgeOf(n);
    const label = n.sub === "foreign" ? lk("b_foreign") : lk("b_" + b);
    return `<span class="lk-badge lk-b-${b}">${ico(BADGE_ICON[b] || ICON.search)}<span>${esc(label)}</span></span>`;
  }
  const isMobile = (value) => { const n = window.IdIntel && IdIntel.normalize(value); return !!(n && n.sub === "mobile"); };
  function claimRow() {
    return `<div class="lk-claim" id="lkClaim" ${isMobile(state.lkInput) ? "" : "hidden"}><span class="lk-claim-q">${esc(lk("claimQ"))}</span>
      <div class="lk-pills">${["bank", "govt", "delivery", "other"].map((c) => `<button type="button" class="lk-pill ${state.claimedAs === c ? "on" : ""}" data-claim="${c}" aria-pressed="${state.claimedAs === c}">${esc(lk("c_" + c))}</button>`).join("")}</div></div>`;
  }
  const ALSO = `<p class="lk-also"><span>${"{also}"}</span> <a href="https://sancharsaathi.gov.in/sfc/" target="_blank" rel="noopener noreferrer">Chakshu · Sanchar Saathi</a> <a href="https://cybercrime.gov.in/" target="_blank" rel="noopener noreferrer">National Cyber Crime Portal</a></p>`;
  function lookupResult(L) {
    if (!L) return "";
    if (!L.data) return `<p class="lookup-res" id="lookupRes">${esc(L.msg)}</p>`;
    const d = L.data, lv = d.verdictLevel || (d.reports ? "amber" : "grey");
    const zeroAmber = lv === "amber" && !d.reports;
    const reasons = (d.reasons || []).slice(zeroAmber ? 1 : 0);
    const noun = lk("n_" + d.kind);
    const upiLine = (d.advice || []).find((a) => /check the name your UPI app shows/i.test(a));
    const otherAdvice = (d.advice || []).filter((a) => a !== upiLine);
    return `<div class="lk-res lv-${lv}" id="lookupRes" aria-live="polite">
      <div class="lk-head"><span class="lk-ico">${ico(LV_ICON[lv])}</span><div><h3>${esc(d.title || lk("warnSigns"))}</h3><p class="lk-id">${esc(d.label || noun)} · <b>${esc(d.masked)}</b>${d.sample ? ' <em class="tag-sample">sample</em>' : ""}</p></div></div>
      <p class="lk-headline">${esc(d.headline || "")}</p>
      ${reasons.length ? `<ul class="lk-reasons">${reasons.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>` : ""}
      ${(d.info || []).length ? `<ul class="lk-info">${d.info.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>` : ""}
      ${upiLine ? `<p class="lk-upi">${ico(ICON.eye)}<span>${esc(upiLine)}</span></p>` : ""}
      ${otherAdvice.map((a) => `<p class="lk-adv">${esc(a)}</p>`).join("")}
      ${(d.notes || []).map((x) => `<p class="lk-note">${esc(x)}</p>`).join("")}
      <p class="lk-where">${esc(d.where === "device" ? lk("deviceChecked") : lk("cloudChecked"))}</p>
      ${d.sub === "helpline" ? "" : `<div class="lk-actions">
        <button type="button" class="btn btn-danger sm" id="lkReportBtn" aria-expanded="${!!L.reportOpen}">${ico(ICON.flag)} ${esc(lk("reportQ").replace("{noun}", noun))}</button>
        ${d.kind !== "sms" ? `<button type="button" class="lk-link" id="lkDisputeBtn" aria-expanded="${!!L.disputeOpen}">${esc(lk(d.kind === "upi" ? "disputeUpi" : "dispute"))}</button>` : ""}
      </div>`}
      ${L.reportOpen ? `<div class="lk-report"><p class="small">${esc(lk("pickType"))}</p><div class="lk-pills">${IdIntel.REPORT_TYPES.map(([k, label]) => `<button type="button" class="lk-pill lk-rtype" data-rtype="${k}">${esc(label)}</button>`).join("")}</div></div>` : ""}
      ${L.reportMsg ? `<p class="lk-msg ${L.reportErr ? "err" : ""}" id="lkReportMsg">${esc(L.reportMsg)}</p>` : ""}
      ${L.disputeOpen ? `<form class="lk-dispute" id="disputeForm"><p class="small">${esc(lk("disputeSub"))}</p><textarea name="note" rows="2" maxlength="300" aria-label="${esc(lk("dispute"))}"></textarea><button class="btn btn-ghost sm" type="submit">${esc(lk("disputeSend"))}</button></form>` : ""}
      ${L.disputeMsg ? `<p class="lk-msg ${L.disputeErr ? "err" : ""}" id="lkDisputeMsg">${esc(L.disputeMsg)}</p>` : ""}
      ${ALSO.replace("{also}", esc(lk("alsoCheck")))}
    </div>`;
  }
  function lookupCard() {
    return `<section class="card lookup" id="lookupCard"><h2>${ico(ICON.search)} ${esc(t("lookupTitle"))}</h2><p class="muted small">${esc(t("lookupSub"))}</p>
      <form id="lookupForm" class="lookup-row">
        <div class="lk-field"><input id="lookupId" name="q" inputmode="text" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="${esc(t("lookupPh"))}" maxlength="300" value="${esc(state.lkInput)}" aria-describedby="lkBadge"/>
          <button type="button" class="lk-paste" id="lkPaste" aria-label="${esc(t("paste"))}">${ico(ICON.paste)}<span>${esc(t("paste"))}</span></button></div>
        <button class="btn btn-primary sm" type="submit" ${state.lkBusy ? "disabled" : ""}>${esc(t("lookupBtn"))}</button></form>
      <div class="lk-badge-row" id="lkBadge" aria-live="polite">${badgeHtml(state.lkInput)}</div>
      ${claimRow()}
      ${lookupResult(state.lookup)}</section>`;
  }
  function msgIdsBlock(r) {
    const list = r.idReports || [];
    if (!list.length) return "";
    return `<h3>${esc(lk("inMsg"))}</h3><ul class="ids">${list.map((x) => {
      const lv = x.verdictLevel || (x.reports ? "red" : "grey");
      const noun = x.label || (x.kind === "upi" ? "UPI" : t("ch_call"));
      let line;
      if (!x.verdictLevel) line = x.reports ? t("reportedTimes").replace("{n}", x.reports) : t("notReported");
      else if (x.reports > 0) line = (lv === "red" ? "This " + lk("n_" + x.kind) + " in the message — " : "") + x.headline;
      else if (lv === "amber") line = (x.reasons || []).join(" · ");
      else line = x.headline + ((x.info || [])[0] ? " " + x.info[0] : "");
      const upi = (x.advice || []).find((a) => /UPI app shows/i.test(a));
      return `<li class="id-${lv}"><div class="id-top"><span class="lv-pill lv-${lv}">${esc(x.title || (x.reports ? "Reported" : "No reports yet"))}</span><b>${esc(noun)} ${esc(x.masked)}</b>${x.sample ? ' <em class="tag-sample">sample</em>' : ""}</div><span>${esc(line)}</span>${upi ? `<small class="id-upi">${esc(upi)}</small>` : ""}</li>`;
    }).join("")}</ul>`;
  }
  async function runLookup() {
    const id = String(state.lkInput || "").trim();
    if (!id) { const el = $("#lookupId"); if (el) el.focus(); return; }
    const n = IdIntel.normalize(id);
    if (!n) { state.lookup = { msg: t("lookupBad") }; render(); return; }
    state.lkBusy = true;
    const claimed = n.sub === "mobile" ? state.claimedAs : "";
    const d = await Api.lookup(id, claimed);
    state.lkBusy = false;
    state.lookup = d ? { data: d, input: id } : { msg: t("lookupBad") };
    render();
    const res = $("#lookupRes"); if (res && res.scrollIntoView) res.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  /* ---------- Check screen ---------- */
  function verdictCard(r) {
    const v = r.verdict;
    const icon = v === "scam" ? ico(ICON.alert) : v === "suspicious" ? ico(ICON.alert) : ico(ICON.check);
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
      ${r.verdict !== "safe" && state.analyzed && r.signals.some((s) => s.span) ? `<h3>${esc(t("hlTitle"))}</h3><div class="hl-msg" id="hlMsg">${highlighted(state.analyzed, r.signals)}</div><p class="hl-tip" id="hlTip" hidden></p>` : ""}
      ${msgIdsBlock(r)}
      <h3>${esc(t("whatNow"))}</h3>
      <ol class="advice">${r.advice.map((a) => `<li>${esc(pick(a))}</li>`).join("")}</ol>
      <div class="actions">
        <button class="btn btn-ghost" id="speakBtn">${ico(ICON.mic)} ${esc(t("readAloud"))}</button>
        ${v !== "safe" ? `<button class="btn btn-danger" id="openReport">${ico(ICON.flag)} ${esc(t("reportBtn"))}</button>` : ""}
        <button class="btn btn-ghost" id="alertCardBtn">${ico(ICON.image)} ${esc(t("alertCard"))}</button>
        <button class="btn btn-wa" id="shareResult">${ico(ICON.share)} ${esc(t("warnFamily"))}</button>
        ${(window.SS_CONFIG || {}).explainEnabled ? `<button class="btn btn-ghost" id="aiBtn">${esc(t("explainMore"))}</button>` : ""}
      </div>
      ${state.ai ? `<div class="ai-box">${esc(state.ai).replace(/\n/g, "<br>")}<small>${esc(t("aiNote"))}</small></div>` : ""}
      <p class="where">${r.where === "cloud" ? esc(t("checkedCloud")) : esc(t("checkedDevice"))} · ${esc(r.engine)}</p>
      ${state.card ? `<div class="alert-card" id="alertCardBox"><p class="muted">${esc(t("alertCardSub"))}</p><img id="alertCardImg" alt="${esc(t("alertCard"))}" src="${state.card}"/>
        <div class="actions"><button class="btn btn-wa" id="shareCard" type="button">${ico(ICON.share)} ${esc(t("shareCard"))}</button><button class="btn btn-ghost" id="downloadCard" type="button">${ico(ICON.download)} ${esc(t("download"))}</button></div></div>` : ""}
      ${v !== "safe" ? authPanel(r) : ""}
      ${state.reportOpen ? reportForm(r) : ""}
      ${state.reportMsg ? `<p class="ok-msg">${esc(state.reportMsg)}</p>` : ""}
    </section>`;
  }

  function authPanel(r) {
    const summary = Detector.complaintSummary(state.analyzed || state.text, r);
    return `<div class="auth" id="authPanel"><h3>${esc(t("authTitle"))}</h3><p class="muted">${esc(t("authSub"))}</p>
      <ol class="emergency"><li>${esc(t("emergency1"))}</li><li>${esc(t("emergency2"))}</li><li>${esc(t("emergency3"))}</li></ol>
      <div class="actions"><a class="btn btn-danger" id="call1930" href="tel:1930">${ico(ICON.phone)} ${esc(t("call1930"))}</a>
      <a class="btn btn-primary" id="openPortal" href="https://cybercrime.gov.in/" target="_blank" rel="noopener">${ico(ICON.globe)} ${esc(t("openPortal"))}</a></div>
      <label class="small">${esc(t("complaintTitle"))}<textarea id="complaintText" rows="8">${esc(summary)}</textarea></label>
      <button class="btn btn-ghost block" id="copyComplaint">${ico(ICON.copy)} ${esc(t("copySummary"))}</button></div>`;
  }

  function reportForm(r) {
    const types = Detector.SCAM_TYPES;
    const saved = localStorage.getItem("ss_city") || "Bengaluru";
    return `<form class="report" id="reportForm">
      <h3>${esc(t("reportTitle"))}</h3><p class="muted">${esc(t("reportSub"))}</p>
      <label>${esc(t("type"))}<select name="type">${types.map((x) => `<option value="${x}" ${x === r.scamType ? "selected" : ""}>${esc(t("t_" + x))}</option>`).join("")}</select></label>
      <label>${esc(t("city"))}<input name="city" list="cityList" value="${esc(saved)}" maxlength="40" required/>
        <datalist id="cityList">${CITIES.map((c) => `<option value="${c}">`).join("")}</datalist></label>
      <label>${esc(t("channel"))}<select name="channel">${CHANNELS.map((c) => `<option value="${c}">${esc(t("ch_" + c))}</option>`).join("")}</select></label>
      ${r.ids && r.ids.length ? `<label class="chk"><input type="checkbox" name="countIds" checked/> ${esc(t("countIds"))}</label>` : ""}
      <button class="btn btn-danger block" type="submit">${esc(t("submit"))}</button>
    </form>`;
  }

  function featureStrip() {
    const ic = {
      offline: '<path d="M12 3v9"/><path d="M7.2 6.2a7 7 0 1 0 9.6 0"/>',
      share: '<circle cx="6" cy="12" r="2"/><circle cx="17" cy="7" r="2"/><circle cx="17" cy="17" r="2"/><path d="m8 11.2 7-3.2M8 12.8l7 3.2"/>',
      lang: '<path d="M4 5h9M8.5 3v2c0 3.5-1.8 6-4.5 7.2"/><path d="M6.5 8.5c1.2 2 3 3.3 5.5 4"/><path d="m12.5 20 3.5-8 3.5 8"/><path d="M13.8 17.2h4.4"/>',
    };
    const pill = (k, label) => '<li class="feat-pill"><svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + ic[k] + '</svg><span>' + label + '</span></li>';
    return '<ul class="feat-strip" aria-label="Key features">' + pill("offline", "Works Offline") + pill("share", "Share from WhatsApp") + pill("lang", "4 Languages \u00b7 1930 Help") + '</ul>';
  }

  function viewCheck() {
    return `
    <section class="hero">
      <div class="hero-head">
        <div class="hero-copy">
          <h1>${esc(t("heroTitle"))}</h1>
          <p class="lead">${esc(t("heroSub"))}</p>
        </div>
        <img class="hero-art" src="/hero-shield-india.png" width="640" height="480" alt="" aria-hidden="true" decoding="async" />
      </div>
      ${featureStrip()}
      <div class="input-card">
        <textarea id="msg" rows="5" maxlength="4000" placeholder="${esc(t("placeholder"))}" aria-label="${esc(t("placeholder"))}">${esc(state.text)}</textarea>
        <div class="input-row">
          <div class="tool-left">
            <button class="btn btn-ghost sm" id="pasteBtn" type="button">${ico(ICON.paste)} ${esc(t("paste"))}</button>
            <label class="btn btn-ghost sm" id="ocrLabel">${ico(ICON.image)} ${esc(t("ocrBtn"))}<input type="file" id="ocrFile" accept="image/*" hidden /></label>
            <button class="btn btn-ghost sm" id="qrBtn" type="button">${ico(ICON.camera)} ${esc(state.qrOn ? t("qrStop") : t("qrBtn"))}</button>
            <button class="btn btn-ghost sm" id="clearBtn" type="button">${esc(t("clear"))}</button>
          </div>
          <button class="btn btn-primary" id="checkBtn" type="button" ${state.busy ? "disabled" : ""}>${esc(state.busy ? t("checking") : t("check"))}</button>
        </div>
      </div>
      ${state.qrOn ? `<div class="qr-box"><video id="qrVideo" playsinline muted></video></div>` : ""}
      ${state.ocr ? `<p class="ocr-status" id="ocrStatus">${esc(state.ocr)}</p>` : ""}
      <p class="muted small">${esc(t("tryExample"))}</p>
      <div class="chips">${Object.keys(EXAMPLES).map((k) => `<button class="chip-btn" data-ex="${k}" type="button">${esc(t(k))}</button>`).join("")}</div>
    </section>
    ${state.result ? verdictCard(state.result) : ""}
    ${lookupCard()}
    <section class="rules"><h2>${esc(t("rulesTitle"))}</h2><ol>${["r1", "r2", "r3", "r4", "r5"].map((k) => `<li>${esc(t(k))}</li>`).join("")}</ol></section>
    <a class="sos" href="tel:1930">${ico(ICON.phone)} ${esc(t("helpCall"))}</a>
    <p class="disclaimer">${esc(t("disclaimer"))}</p>`;
  }

  /* ---------- Trends / scam map ---------- */
  // Label placement per city: [text-anchor, side, vertical] so neighbouring cities never collide.
  // side: -1 left / 0 centred / 1 right of the pin; vertical: "a" above, "m" level, "b" below.
  const CITY_LABEL = {
    Delhi: ["middle", 0, "a"], Jaipur: ["end", -1, "m"], Lucknow: ["start", 1, "m"], Patna: ["start", 1, "m"],
    Ahmedabad: ["start", -1, "a"], Indore: ["middle", 0, "b"], Kolkata: ["start", 1, "m"], Bhubaneswar: ["start", 1, "m"],
    Mumbai: ["end", -1, "m"], Pune: ["middle", 0, "b"], Hyderabad: ["start", 1, "m"], Bengaluru: ["end", -1, "m"],
    Chennai: ["start", 1, "m"], Kochi: ["end", -1, "m"], Guwahati: ["start", 1, "m"],
  };

  function mapSvg(cities) {
    const M = window.IndiaMap;
    if (!M) return "";
    const max = Math.max(1, ...cities.map((c) => c.count));
    const land = M.STATES.map(([, d]) => '<path d="' + d + '"/>').join("");
    const pins = cities.filter((c) => CITY_COORDS[c.city]).slice()
      .sort((p, q) => (p.real ? 1 : 0) - (q.real ? 1 : 0) || q.count - p.count) // big & sample first, real hotspots on top
      .map((c) => {
        const [x, y] = M.project(CITY_COORDS[c.city].lon, CITY_COORDS[c.city].lat).map((v) => +v.toFixed(1));
        const r = 6 + 17 * Math.sqrt(c.count / max);
        const tip = c.city + ": " + c.count + " " + t("reportsTotal") + (c.real ? " (" + c.real + " " + t("realReports") + ")" : "") + (c.topType ? " · " + t("mapTop") + ": " + t("t_" + c.topType) : "");
        const [anchor, side, v] = CITY_LABEL[c.city] || ["middle", 0, "a"];
        const lx = (x + side * (r + 4) + (anchor === "start" && side < 0 ? -18 : 0)).toFixed(1);
        const ly = (v === "a" ? y - r - 6 : v === "b" ? y + r + 15 : y + 5).toFixed(1);
        const label = c.count >= 3 || c.real ? '<text class="pin-label" x="' + lx + '" y="' + ly + '" text-anchor="' + anchor + '">' + esc(c.city) + " " + c.count + "</text>" : "";
        return '<g class="pin ' + (c.real ? "pin-real" : "pin-sample") + '"><title>' + esc(tip) + "</title>" +
          (c.real ? '<circle class="halo" cx="' + x + '" cy="' + y + '" r="' + (r + 7).toFixed(1) + '"/>' : "") +
          '<circle class="dot" cx="' + x + '" cy="' + y + '" r="' + r.toFixed(1) + '"/><circle class="core" cx="' + x + '" cy="' + y + '" r="2.6"/>' + label + "</g>";
      }).join("");
    return '<div class="map-wrap"><svg viewBox="-46 0 ' + (M.W + 46) + " " + M.H + '" class="map" role="img" aria-label="' + esc(t("mapAria")) + '">' +
      '<defs><g id="ssIndia">' + land + '</g></defs>' +
      '<g class="land"><use href="#ssIndia" class="land-outline"/><use href="#ssIndia" class="land-fill"/></g>' + pins + "</svg></div>" +
      '<ul class="map-legend" aria-label="legend"><li><i class="lg lg-real"></i>' + esc(t("mapReal")) + '</li><li><i class="lg lg-sample"></i>' + esc(t("mapSample")) + '</li><li><i class="lg lg-size"></i>' + esc(t("mapSize")) + "</li></ul>";
  }

  function viewTrends() {
    const s = state.stats;
    if (!s) { Api.stats().then((x) => { state.stats = x; render(); }); return `<p class="muted center">…</p>`; }
    const maxT = Math.max(1, ...s.byType.map((x) => x.count));
    const maxD = Math.max(1, ...s.daily.map((x) => x.count));
    return `
    <section>
      <h1 class="page-title">${esc(t("trendsTitle"))}</h1>
      <p class="muted">${esc(t("trendsSub"))}</p>
      <p class="sample-note">${esc(t("sampleNote"))} ${esc(t("liveNote"))}</p>
      <div class="kpis"><div><b>${s.total}</b><span>${esc(t("reportsTotal"))}</span></div><div class="k-real"><b>${s.real}</b><span>${esc(t("realReports"))}</span></div><div class="k-sample"><b>${s.sample}</b><span>${esc(t("sampleReports"))}</span></div></div>
      <div class="card map-card">${mapSvg(s.byCity)}</div>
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
      <p class="where">${s.where === "cloud" ? esc(t("online")) : esc(t("offline"))}</p>
    </section>`;
  }

  /* ---------- Family mode ---------- */
  const waLink = (text) => "https://wa.me/?text=" + encodeURIComponent(text);
  function viewFamily() {
    return `
    <section>
      <img class="family-art" src="/family-guide-india.png" width="800" height="450" alt="An Indian family checking a phone together, protected by a tricolour shield" decoding="async" />
      <h1 class="page-title">${esc(t("familyTitle"))}</h1>
      <p class="muted">${esc(t("familySub"))}</p>
      ${FAMILY_CARDS.map((c, i) => `
        <article class="card share-card">
          <div class="share-head"><h2>${esc(t("t_" + c.type))}</h2></div>
          <pre class="share-text">${esc(c.text)}</pre>
          <div class="actions">
            <a class="btn btn-wa" href="${waLink(c.text + "\n— via ScamShield")}" target="_blank" rel="noopener">${ico(ICON.share)} ${esc(t("shareWA"))}</a>
            <button class="btn btn-ghost" data-copy="${i}">${ico(ICON.copy)} ${esc(t("copy"))}</button>
          </div>
        </article>`).join("")}
    </section>`;
  }

  /* ---------- Help ---------- */
  function viewHelp() {
    return `
    <section>
      <h1 class="page-title">${esc(t("helpTitle"))}</h1>
      <a class="help-item urgent" href="tel:1930"><b>${ico(ICON.phone)} ${esc(t("helpCall"))}</b><span>${esc(t("helpCallSub"))}</span></a>
      <a class="help-item" href="https://cybercrime.gov.in" target="_blank" rel="noopener"><b>${ico(ICON.globe)} ${esc(t("helpPortal"))}</b><span>${esc(t("helpPortalSub"))}</span></a>
      <a class="help-item" href="https://sancharsaathi.gov.in/sfc/" target="_blank" rel="noopener"><b>${ico(ICON.eye)} ${esc(t("helpChakshu"))}</b><span>${esc(t("helpChakshuSub"))}</span></a>
      <div class="help-item"><b>${ico(ICON.bank)} ${esc(t("helpBank"))}</b><span>${esc(t("helpBankSub"))}</span></div>
      <h2 class="section-title">${esc(t("factsTitle"))}</h2>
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
    return `${t("protectHead")}\nScamShield: ${v} (${r.score}/100)${r.scamType ? " · " + t("t_" + r.scamType) : ""}\n${reasons}${extra ? "\n" + extra : ""}\n\n${t("alertFoot")}\ncybercrime.gov.in\n${t("checkedWith")}: ${appLink()}`;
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
    const sb = $("#simpleBtn"); if (sb) { sb.setAttribute("aria-pressed", String(simple)); sb.title = t("simpleMode"); sb.textContent = simple ? "Aa+" : "Aa"; }
    const tb = $("#testBtn"); if (tb) { const on = testOn(); tb.setAttribute("aria-pressed", String(on)); tb.title = t("testMode"); tb.textContent = on ? "Test ON" : "Test"; }
    const chip = $("#syncChip");
    // Before the first /health reply, don't claim OFFLINE MODE while the browser is online.
    const cloud = Api.online || (!Api.checked && navigator.onLine !== false && Api.configured);
    chip.textContent = cloud ? "CLOUD CONNECTED" : "OFFLINE MODE";
    chip.className = "chip " + (cloud ? "chip-ok" : "chip-muted");
  }

  async function runCheck() {
    const text = ($("#msg") || {}).value || state.text;
    state.text = text;
    if (!text.trim()) { $("#msg").focus(); return; }
    const gen = ++checkGen;
    state.busy = true; state.reportOpen = false; state.reportMsg = ""; state.ai = ""; state.card = null; state.cardBlob = null; render();
    const result = await Api.analyze(text);
    if (gen !== checkGen) return;
    state.result = result; state.analyzed = text.slice(0, 4000);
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
    if (el.id === "lkPaste") {
      try {
        if (navigator.clipboard && navigator.clipboard.readText) {
          const v = (await navigator.clipboard.readText()).trim().slice(0, 300);
          state.lkInput = v; const inp = $("#lookupId"); if (inp) inp.value = v; updateLookupLive(); return;
        }
      } catch {}
      const inp = $("#lookupId"); if (inp) { inp.focus(); inp.placeholder = lk("pasteFail"); } return;
    }
    if (el.dataset.claim) {
      state.claimedAs = state.claimedAs === el.dataset.claim ? "" : el.dataset.claim;
      if (state.lookup && state.lookup.data && state.lookup.input === String(state.lkInput).trim()) { runLookup(); return; }
      document.querySelectorAll("[data-claim]").forEach((b) => { const on = b.dataset.claim === state.claimedAs; b.classList.toggle("on", on); b.setAttribute("aria-pressed", String(on)); });
      return;
    }
    if (el.id === "lkReportBtn" && state.lookup) { state.lookup.reportOpen = !state.lookup.reportOpen; state.lookup.disputeOpen = false; render(); return; }
    if (el.id === "lkDisputeBtn" && state.lookup) { state.lookup.disputeOpen = !state.lookup.disputeOpen; state.lookup.reportOpen = false; render(); return; }
    if (el.dataset.rtype && state.lookup && state.lookup.data) {
      const L = state.lookup;
      el.disabled = true;
      const res = await Api.reportId(L.input, el.dataset.rtype, L.data.sub === "mobile" ? state.claimedAs : "");
      L.reportOpen = false; L.reportErr = !res.ok;
      L.reportMsg = !res.ok ? res.message : res.test ? lk("reportedTest") : res.where === "device" ? lk("reportedOffline") : lk("reportedThanks");
      if (res.ok && res.result) L.data = res.result;
      render(); return;
    }
    if (el.id === "speakBtn") { if (!speak(state.result)) el.textContent = t("noVoice"); return; }
    if (el.id === "alertCardBtn") {
      try {
        const canvas = alertCard(state.result);
        state.card = canvas.toDataURL("image/png");
        state.cardBlob = await new Promise((ok) => canvas.toBlob((b) => ok(b), "image/png"));
      } catch { state.card = null; state.cardBlob = null; }
      render(); const b = $("#alertCardBox"); if (b) b.scrollIntoView({ behavior: "smooth", block: "center" }); return;
    }
    if (el.id === "downloadCard") { e.preventDefault(); savePng(state.cardBlob || state.card); return; }
    if (el.id === "shareCard") {
      const txt = shareTextFor(state.result);
      const blob = state.cardBlob;
      try {
        if (blob && navigator.canShare && navigator.canShare({ files: [new File([blob], "scamshield-alert.png", { type: "image/png" })] })) {
          await navigator.share({ files: [new File([blob], "scamshield-alert.png", { type: "image/png" })], text: txt });
          return;
        }
      } catch (err) { if (err && err.name === "AbortError") return; }
      savePng(blob || state.card);
      window.open(waLink(txt), "_blank", "noopener");
      return;
    }
    if (el.id === "copyComplaint") {
      const ta = $("#complaintText");
      const ok = await copyText(ta ? ta.value : "");
      if (ok) el.textContent = t("copied");
      else { if (ta) { ta.focus(); ta.select(); } el.textContent = t("copyFail"); }
      return;
    }
    if (el.dataset.ex) { state.text = EXAMPLES[el.dataset.ex]; state.result = null; state.ocr = ""; render(); runCheck(); return; }
    if (el.id === "checkBtn") { runCheck(); return; }
    if (el.id === "clearBtn") { checkGen++; state.text = ""; state.result = null; state.ocr = ""; state.card = null; state.cardBlob = null; render(); return; }
    if (el.id === "pasteBtn") {
      try {
        if (navigator.clipboard && navigator.clipboard.readText) {
          state.text = await navigator.clipboard.readText();
          state.ocr = "";
          render();
          return;
        }
      } catch { /* permission blocked or unsupported */ }
      state.ocr = t("pasteHint");
      render();
      const box = $("#msg");
      if (box) box.focus();
      return;
    }
    if (el.id === "openReport") { state.reportOpen = !state.reportOpen; if (state.reportOpen) state.reportKey = (crypto.randomUUID && crypto.randomUUID()) || String(Date.now()); render(); return; }
    if (el.id === "shareResult") {
      const txt = shareTextFor(state.result);
      if (navigator.share) { try { await navigator.share({ text: txt }); return; } catch {} }
      window.open(waLink(txt), "_blank", "noopener"); return;
    }
    if (el.dataset.copy != null) {
      const c = FAMILY_CARDS[Number(el.dataset.copy)];
      const ok = await copyText(c.text);
      el.textContent = ok ? t("copied") : t("copyFail");
      if (ok) setTimeout(render, 1500);
      return;
    }
    if (el.id === "aiBtn") {
      el.disabled = true; el.textContent = t("explaining");
      state.ai = (await Api.explain(state.text, lang)) || ""; render(); return;
    }
  });

  document.addEventListener("submit", async (e) => {
    if (e.target.id === "lookupForm") {
      e.preventDefault();
      state.lkInput = String(new FormData(e.target).get("q") || "").trim();
      runLookup(); return;
    }
    if (e.target.id === "disputeForm" && state.lookup && state.lookup.data) {
      e.preventDefault();
      const L = state.lookup;
      const r = await Api.dispute(L.input, String(new FormData(e.target).get("note") || "").trim());
      L.disputeOpen = !r.ok && !r.offline ? true : false; L.disputeErr = !r.ok; L.disputeMsg = r.message;
      render(); return;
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
  function updateLookupLive() {
    const b = $("#lkBadge"); if (b) b.innerHTML = badgeHtml(state.lkInput);
    const c = $("#lkClaim"); if (c) c.hidden = !isMobile(state.lkInput);
  }
  document.addEventListener("input", (e) => {
    if (e.target.id === "msg") state.text = e.target.value;
    if (e.target.id === "lookupId") { state.lkInput = e.target.value; updateLookupLive(); }
  });
  // Screenshot / QR image -> text -> auto-check. Used by the Screenshot button and by images shared from Android.
  async function analyzeImage(file) {
    state.ocr = t("qrChecking"); render();
    try {
      const qr = await Qr.decodeFile(file);
      if (qr && qr.trim()) {
        state.text = qr.trim();
        state.ocr = "QR";
        state.result = null;
        render();
        runCheck();
        return;
      }
    } catch { /* not a QR image — read it as a screenshot */ }
    state.ocr = t("ocrLoading"); render();
    try { const text = await Ocr.read(file, lang, (p) => { const s = $("#ocrStatus"); if (s) s.textContent = t("ocrLoading") + " " + Math.round(p * 100) + "%"; });
      if (!text.trim()) throw new Error("empty");
      state.text = text.trim(); state.ocr = state.text.slice(0, 80) + (state.text.length > 80 ? "…" : ""); state.result = null; render(); runCheck();
    } catch { state.ocr = t("ocrFail"); render(); }
  }
  document.addEventListener("change", async (e) => {
    if (e.target.id === "langSel") { lang = LANGS.includes(e.target.value) ? e.target.value : "en"; localStorage.setItem("ss_lang", lang); render(); return; }
    if (e.target.id === "ocrFile" && e.target.files && e.target.files[0]) {
      const file = e.target.files[0];
      e.target.value = "";
      analyzeImage(file);
    }
  });
  // tap a highlight -> show its reason (tooltips don't work on touch screens)
  document.addEventListener("focusin", (e) => { const m = e.target.closest && e.target.closest("mark.hl"); const tip = $("#hlTip"); if (m && tip) { tip.textContent = m.dataset.tip; tip.hidden = false; } });
  document.addEventListener("keydown", (e) => { if (e.target.id === "msg" && e.key === "Enter" && (e.ctrlKey || e.metaKey)) runCheck(); });

  async function openCamera() {
    const md = navigator.mediaDevices;
    if (!md || !md.getUserMedia) return null;
    try { return await md.getUserMedia({ video: { facingMode: "environment" }, audio: false }); }
    catch {
      try { return await md.getUserMedia({ video: true, audio: false }); }
      catch { return null; }
    }
  }
  async function startQr() {
    stopQr();
    const stream = await openCamera();
    if (!stream) { state.ocr = t("qrDenied"); render(); return; }
    state.qrStream = stream;
    let detector = null;
    if (typeof window.BarcodeDetector === "function") {
      try { detector = new window.BarcodeDetector({ formats: ["qr_code"] }); }
      catch { detector = null; }
    }
    if (!detector) {
      try { await Qr.load(); }
      catch { stopQr(); state.ocr = t("qrLoadFail"); render(); return; }
    }
    state.qrOn = true; state.ocr = ""; render();
    const video = $("#qrVideo");
    if (!video || !state.qrStream) { stopQr(); return; }
    video.muted = true;
    video.srcObject = state.qrStream;
    const played = video.play();
    if (played && typeof played.catch === "function") {
      played.catch(() => {
        if (state.qrOn && !(video.videoWidth > 0)) { stopQr(); state.ocr = t("qrDenied"); render(); }
      });
    }
    let busy = false;
    let nativeFails = 0;
    const tick = async () => {
      if (!state.qrOn) return;
      if (!busy && video.readyState >= 2) {
        busy = true;
        try {
          let value = "";
          if (detector) {
            try {
              const codes = await detector.detect(video);
              nativeFails = 0;
              value = codes && codes[0] && codes[0].rawValue;
            } catch {
              nativeFails += 1;
              if (nativeFails >= 3) {
                detector = null;
                try { await Qr.load(); } catch { stopQr(); state.ocr = t("qrLoadFail"); render(); return; }
              }
            }
          }
          if (!detector && state.qrOn) value = await Qr.decodeVideo(video);
          if (value && state.qrOn) { stopQr(); state.text = String(value); state.ocr = ""; render(); runCheck(); return; }
        } catch { /* keep scanning */ }
        busy = false;
      }
      if (state.qrOn) state.qrTimer = requestAnimationFrame(tick);
    };
    state.qrTimer = requestAnimationFrame(tick);
  }
  window.addEventListener("hashchange", () => { stopQr(); if (location.hash.includes("trends")) state.stats = null; render(); window.scrollTo(0, 0); });
  window.addEventListener("beforeinstallprompt", (e) => {
    e.preventDefault();
    state.installEvent = e;
    const bar = document.getElementById("installBar");
    if (bar) bar.hidden = false;
  });
  document.addEventListener("click", async (e) => {
    if (e.target && e.target.id === "installBtn" && state.installEvent) {
      state.installEvent.prompt();
      try { await state.installEvent.userChoice; } catch {}
      state.installEvent = null;
      const bar = document.getElementById("installBar");
      if (bar) bar.hidden = true;
    }
  });
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js").catch(() => {});
  const shared = (typeof shareTextFromSearch === "function") ? shareTextFromSearch(location.search) : "";
  if (shared) {
    state.text = shared;
    history.replaceState({}, "", location.pathname + location.hash);
  }
  Api.onStatus(render);
  window.addEventListener("online", () => { Api.ping(); });
  window.addEventListener("offline", () => { Api.ping(); });
  render();
  Api.ping();
  if (shared) runCheck();
  if (typeof takeSharedImage === "function" && /[?&]shared_image=/.test(location.search)) {
    takeSharedImage(location.search, window.caches, history, location).then((file) => { if (file) analyzeImage(file); });
  }
})();
