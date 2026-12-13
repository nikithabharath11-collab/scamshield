/*
 * ScamShield identifier intelligence — works with ZERO community reports.
 * Shared by the Lambda (require) and the browser offline mode (window.IdIntel).
 * Inspects a phone number, UPI ID / upi://pay link, or SMS sender header and returns
 * day-1 warning signs (TRAI 1600 / 140 series, foreign numbers, bank impersonation,
 * unknown UPI handles, suspicious UPI words, TRAI DLT SMS header suffixes) plus a
 * Red / Amber / Grey verdict that combines those signs with report metadata.
 */
(function (root) {
  const UPI_HANDLES = ["ybl", "ibl", "axl", "okaxis", "okhdfcbank", "okicici", "oksbi", "paytm", "ptyes", "ptaxis", "pthdfc", "ptsbi", "upi", "apl", "rapl", "yapl", "icici", "sbi", "hdfcbank", "barodampay", "fbl", "kotak", "indus", "mahb", "cnrb", "pnb", "boi", "uboi", "unionbank", "airtel", "jio", "freecharge", "amazonpay", "naviaxis", "slc", "fam", "superyes", "pingpay", "waaxis", "wahdfcbank", "waicici", "wasbi", "axisbank", "yesbank", "idbi", "federal", "rbl", "citi", "hsbc", "sc", "dbs", "kvb", "tmb", "cub", "sib", "csb", "dcb", "bandhan", "au", "equitas", "ujjivan", "jupiteraxis", "fi", "sliceaxis", "cred", "ikwik", "axisb", "yesbankltd", "idfcbank", "okbizaxis", "postbank", "aubank", "kbl", "indianbank", "centralbank", "iob", "psb", "allbank", "dlb", "jkb", "kmbl", "tjsb", "abfspay", "yesg", "pockets", "timecosmos", "axisbank", "hdfcbankjd"];
  const HANDLE_SET = new Set(UPI_HANDLES);
  // bank token in the local part -> handles that genuinely belong to that bank
  const BANK_HANDLES = {
    sbi: ["sbi", "oksbi", "ptsbi", "wasbi"],
    hdfc: ["hdfcbank", "okhdfcbank", "pthdfc", "wahdfcbank", "hdfcbankjd"],
    icici: ["icici", "okicici", "waicici", "ibl"],
    axis: ["axisbank", "okaxis", "ptaxis", "waaxis", "axl", "axisb", "naviaxis", "jupiteraxis", "sliceaxis", "okbizaxis"],
    kotak: ["kotak", "kmbl"], pnb: ["pnb"], canara: ["cnrb"], baroda: ["barodampay"], bob: ["barodampay"],
    yesbank: ["yesbank", "ybl", "ptyes", "superyes", "yesbankltd", "yesg"], idfc: ["idfcbank"], indusind: ["indus"],
    rbi: [], npci: [], phonepe: ["ybl", "ibl", "axl"], gpay: ["okaxis", "okhdfcbank", "okicici", "oksbi"], paytm: ["paytm", "ptyes", "ptaxis", "pthdfc", "ptsbi"],
  };
  const LONG_WORDS = ["refund", "support", "helpdesk", "reward", "cashback", "police", "customs", "prize", "lottery", "verify", "customer", "official", "service", "helpline", "update", "income", "tax"];
  const SHORT_WORDS = ["kyc", "care", "cbi", "govt", "rbi", "gov"];
  const UPI_SAFETY = "Before paying, check the name your UPI app shows. If it's not who you expected, stop.";
  const SMS_BANK_NOTE = "A real bank SMS comes from a header ending in -S or -T, not a 10-digit mobile number.";
  const COUNTRIES = { "1": "USA / Canada", "7": "Russia / Kazakhstan", "20": "Egypt", "27": "South Africa", "33": "France", "44": "UK", "49": "Germany", "60": "Malaysia", "61": "Australia", "62": "Indonesia", "63": "Philippines", "65": "Singapore", "66": "Thailand", "81": "Japan", "84": "Vietnam", "86": "China", "92": "Pakistan", "93": "Afghanistan", "94": "Sri Lanka", "95": "Myanmar", "98": "Iran", "234": "Nigeria", "254": "Kenya", "852": "Hong Kong", "855": "Cambodia", "856": "Laos", "880": "Bangladesh", "960": "Maldives", "966": "Saudi Arabia", "971": "UAE", "974": "Qatar", "975": "Bhutan", "977": "Nepal" };
  const HELPLINES = { "1930": "National Cyber Crime Helpline", "112": "Emergency (police / fire / ambulance)", "100": "Police", "181": "Women helpline", "1098": "Child helpline", "14422": "Sanchar Saathi / DoT helpline", "155260": "Cyber fraud helpline (old number)", "1915": "Consumer helpline" };
  const TYPE_LABEL = { kyc: "KYC / bank", electricity: "electricity bill", parcel: "parcel / courier", upi: "UPI", lottery: "lottery / prize", job: "fake job / task", refund: "UPI refund", digital_arrest: "digital arrest", investment: "investment", loan: "loan app", phishing_link: "phishing link", apk: "fake app", otp: "OTP theft", fastag: "FASTag", family: "family impersonation", other: "online fraud" };
  const REPORT_TYPES = [["kyc", "KYC / Bank"], ["refund", "UPI Refund"], ["digital_arrest", "Digital Arrest"], ["job", "Fake Job"], ["electricity", "Electricity"], ["other", "Other"]];
  const CLAIMS = ["", "bank", "govt", "delivery", "other"];

  const upiRe = /^([a-z0-9][a-z0-9._-]{1,255})@([a-z][a-z0-9]{1,63})$/;
  const smsRe = /^([A-Z]{2})-([A-Z0-9]{3,9})(?:-([STGP]))?$/;

  function fromUpiLink(s) {
    const m = String(s).trim().match(/^upi:\/\/pay\?(.*)$/i);
    if (!m) return null;
    const out = {};
    for (const part of m[1].split("&")) {
      const i = part.indexOf("="); if (i < 1) continue;
      let v = part.slice(i + 1); try { v = decodeURIComponent(v.replace(/\+/g, " ")); } catch {}
      out[part.slice(0, i).toLowerCase()] = v.trim();
    }
    return out;
  }

  // -> { kind: "phone"|"upi"|"sms", value, sub, ... } or null
  function normalize(raw) {
    let s = String(raw || "").trim();
    if (!s || s.length > 300) return null;
    const link = fromUpiLink(s);
    if (link) {
      const pa = String(link.pa || "").toLowerCase();
      if (!upiRe.test(pa)) return null;
      return { kind: "upi", value: pa, sub: "upi_link", link: { pa, pn: link.pn || "", am: link.am || "", tn: link.tn || "" } };
    }
    const low = s.toLowerCase();
    if (upiRe.test(low)) return { kind: "upi", value: low, sub: "upi" };
    const up = s.toUpperCase().replace(/\s+/g, "");
    let m = up.match(smsRe);
    if (m && /[A-Z]/.test(m[2])) return { kind: "sms", value: m[2] + (m[3] ? "-" + m[3] : ""), sub: "sms", prefix: m[1], header: m[2], suffix: m[3] || "" };
    if (/^[A-Z]{6}$/.test(up)) return { kind: "sms", value: up, sub: "sms_legacy", prefix: "", header: up, suffix: "" };
    // phone numbers in the formats people paste
    s = s.replace(/^\((\+?\d{1,3})\)/, "$1");
    if (!/^[+\d][\d\s().-]*$/.test(s)) return null;
    let d = s.replace(/[\s().-]/g, "");
    let intl = false;
    if (d.startsWith("+")) { intl = true; d = d.slice(1); }
    else if (d.startsWith("00")) { intl = true; d = d.slice(2); }
    if (!/^\d{3,15}$/.test(d)) return null;
    if (intl && !d.startsWith("91")) {
      if (d.length < 7) return null;
      const cc = [3, 2, 1].map((n) => d.slice(0, n)).find((c) => COUNTRIES[c]) || d.slice(0, d.length > 11 ? 3 : 2);
      return { kind: "phone", value: "+" + d, sub: "foreign", cc, country: COUNTRIES[cc] || "" };
    }
    if (intl) d = d.slice(2);
    else if (d.length === 12 && d.startsWith("91")) d = d.slice(2);
    if (HELPLINES[d]) return { kind: "phone", value: d, sub: "helpline", name: HELPLINES[d] };
    if (/^1600\d{4,7}$/.test(d)) return { kind: "phone", value: d, sub: "trai1600" };
    if (/^140\d{7}$/.test(d)) return { kind: "phone", value: d, sub: "trai140" };
    if (/^1800\d{6,7}$/.test(d)) return { kind: "phone", value: d, sub: "tollfree" };
    if (d.length === 11 && d.startsWith("0")) {
      if (/^0[6-9]\d{9}$/.test(d)) d = d.slice(1);
      else return { kind: "phone", value: d, sub: "landline" };
    }
    if (/^[6-9]\d{9}$/.test(d)) return { kind: "phone", value: d, sub: "mobile" };
    if (/^\d{10}$/.test(d)) return { kind: "phone", value: d, sub: "invalid" };
    return null;
  }

  function mask(n) {
    if (!n) return "";
    if (n.kind === "sms") return n.value;
    if (n.kind === "upi") return n.value.replace(/^(.{2}).*(@.*)$/, "$1***$2");
    if (n.sub === "foreign") return "+" + n.cc + " " + n.value.slice(1 + n.cc.length, 3 + n.cc.length) + "XXXXX" + n.value.slice(-2);
    if (n.sub === "helpline" || n.sub === "tollfree" || n.sub === "trai1600" || n.sub === "trai140") return n.value;
    return n.value.slice(0, 2) + "XXXXXX" + n.value.slice(-2);
  }
  const KIND_LABEL = { phone: "Phone number", upi: "UPI ID", upi_link: "UPI QR link", sms: "SMS sender" };
  function badgeOf(n) { return !n ? "" : n.sub === "upi_link" ? "upi_link" : n.kind; }

  function tokenStart(local, word) { return new RegExp("(^|[._\\-\\d])" + word).test(local); }

  // Zero-report checks. claimedAs: "" | "bank" | "govt" | "delivery" | "other"
  function inspect(raw, opts) {
    const o = opts || {};
    const n = typeof raw === "object" && raw && raw.kind ? raw : normalize(raw);
    if (!n) return null;
    const claimedAs = CLAIMS.includes(o.claimedAs) ? o.claimedAs : "";
    const warnings = [], info = [], advice = [];
    let label = KIND_LABEL[badgeOf(n) === "upi_link" ? "upi_link" : n.kind];
    if (n.kind === "phone") {
      if (n.sub === "foreign") {
        label = "Foreign number";
        warnings.push({ id: "foreign", text: "Foreign number (+" + n.cc + (n.country ? " " + n.country : "") + ") — very common in WhatsApp task-job, parcel and investment scams. Indian banks, police and couriers never contact you from abroad." });
      } else if (n.sub === "trai1600") {
        info.push({ id: "trai1600", text: "1600 is India's official TRAI series for service and transactional calls from banks, insurance companies and government bodies (mandatory for commercial banks from 1 January 2026)." });
        advice.push("Even on a genuine 1600 call, never share your OTP, UPI PIN, CVV or password.");
      } else if (n.sub === "trai140") {
        info.push({ id: "trai140", text: "140 is TRAI's telemarketing series — this is a promotional / marketing call. Not necessarily a scam, safe to ignore." });
      } else if (n.sub === "tollfree") {
        info.push({ id: "tollfree", text: "1800 toll-free number. Before trusting it, match it with the number on the official website or the back of your card." });
      } else if (n.sub === "helpline") {
        info.push({ id: "helpline", text: "Official helpline: " + n.name + "." });
      } else if (n.sub === "landline") {
        info.push({ id: "landline", text: "Indian landline number (STD code). Banks now call from 1600 numbers." });
      } else if (n.sub === "invalid") {
        warnings.push({ id: "invalid", text: "This is not a valid Indian mobile number — Indian mobiles start with 6, 7, 8 or 9. Numbers in odd formats are often spoofed or internet (VoIP) numbers." });
      } else if (n.sub === "mobile") {
        if (claimedAs === "bank" || claimedAs === "govt") {
          const who = claimedAs === "bank" ? "a bank" : "a government body / police";
          warnings.push({ id: "mobile_claims_" + claimedAs, text: "This is a normal mobile number claiming to be " + who + ". Real Indian banks and government bodies call from 1600 numbers." });
        } else if (claimedAs === "delivery") {
          info.push({ id: "mobile_delivery", text: "Delivery agents do call from mobiles — but a real courier never asks for an OTP, a 'redelivery fee' link or a UPI payment." });
        }
      }
    } else if (n.kind === "upi") {
      const [local, handle] = n.value.split("@");
      const knownHandle = HANDLE_SET.has(handle);
      if (!knownHandle) warnings.push({ id: "upi_unknown_handle", text: "Unknown UPI handle '@" + handle + "' — it is not one of the common Indian bank / app handles (@ybl, @okaxis, @paytm, @ibl …)." });
      const words = [...LONG_WORDS.filter((w) => local.includes(w)), ...SHORT_WORDS.filter((w) => tokenStart(local, w))];
      const banks = Object.keys(BANK_HANDLES).filter((b) => tokenStart(local, b) && !BANK_HANDLES[b].includes(handle));
      if (banks.length) warnings.push({ id: "upi_bank_unrelated", text: "Bank / brand name '" + banks[0] + "' on an unrelated handle '@" + handle + "' — real banks don't collect money through personal-style UPI IDs." });
      if (words.length) warnings.push({ id: "upi_keyword", text: "Suspicious word" + (words.length > 1 ? "s" : "") + " in the UPI ID: '" + words.slice(0, 3).join("', '") + "'. Refunds, KYC, rewards and police fines are never collected by UPI." });
      if (knownHandle && !warnings.length) info.push({ id: "upi_known_handle", text: "'@" + handle + "' is a real Indian UPI handle — but anyone can create an ID on it." });
      if (n.link) {
        if (n.link.am) warnings.push({ id: "upi_link_amount", text: "This QR / link asks you to PAY ₹" + n.link.am + (n.link.pn ? " to '" + n.link.pn + "'" : "") + ". Scanning a QR or entering your PIN never gives you money." });
        else info.push({ id: "upi_link", text: "UPI ID taken from the pasted upi://pay link" + (n.link.pn ? " (payee name shown: '" + n.link.pn + "')" : "") + "." });
      }
      advice.push(UPI_SAFETY);
    } else if (n.kind === "sms") {
      const SUF = { S: "Service", T: "Transactional", G: "Government", P: "Promotional" };
      const bankish = /(SBI|HDFC|ICICI|AXIS|KOTAK|PNB|BOB|CANARA|BNK|BANK|PAYTM|PHONPE|RBI)/.test(n.header);
      if (n.suffix) {
        info.push({ id: "sms_suffix_" + n.suffix, text: "Ends in -" + n.suffix + " = " + SUF[n.suffix] + " message under TRAI rules (-S Service, -T Transactional, -G Government, -P Promotional)." });
        if (n.suffix === "P" && bankish) warnings.push({ id: "sms_bank_promo", text: "A bank-looking name on a PROMOTIONAL (-P) header. Real account alerts, OTPs and KYC notices come on -S or -T headers." });
        if (n.suffix === "G") info.push({ id: "sms_govt", text: "-G headers are reserved for government senders." });
      } else {
        info.push({ id: "sms_legacy", text: "Registered business header" + (n.prefix ? " (" + n.prefix + " = operator / circle code)" : "") + ". TRAI now adds -S, -T, -G or -P at the end to show the message type." });
      }
      info.push({ id: "sms_bank_note", text: SMS_BANK_NOTE });
      advice.push("Even from a genuine header, never click links asking for KYC, PAN or OTP — open your bank's app yourself.");
    }
    return { kind: n.kind, sub: n.sub, badge: badgeOf(n), label, masked: mask(n), claimedAs, warnings, info, advice, link: n.link || null };
  }

  function relTime(iso, now) {
    if (!iso) return "";
    const t = new Date(iso).getTime(); if (!Number.isFinite(t)) return "";
    const ref = now ? new Date(now).getTime() : Date.now();
    const days = Math.floor((ref - t) / 86400000);
    if (days <= 0) return "today";
    if (days === 1) return "yesterday";
    if (days < 14) return days + " days ago";
    if (days < 60) return Math.floor(days / 7) + " weeks ago";
    return Math.floor(days / 30) + " months ago";
  }
  function topTypeOf(types) { const e = Object.entries(types || {}).sort((a, b) => b[1] - a[1])[0]; return e && e[1] > 0 ? e[0] : null; }
  function reportSummary(rep, now) {
    const parts = ["Reported " + rep.reports + (rep.reports === 1 ? " time" : " times")];
    if (rep.topType) parts.push("mostly " + (TYPE_LABEL[rep.topType] || rep.topType) + " scam");
    const rt = relTime(rep.lastReportedAt, now); if (rt) parts.push("last report " + rt);
    if (rep.cities && rep.cities.length) parts.push(rep.cities.slice(0, 3).join(", "));
    return parts.join(" · ");
  }

  const RED_MIN = 3;
  // intel from inspect(); rep = { reports, distinctReporters, topType, lastReportedAt, cities, disputes, sample }
  function verdict(intel, rep, now) {
    const r = Object.assign({ reports: 0, distinctReporters: 0, cities: [], disputes: 0 }, rep || {});
    const distinct = Math.max(0, Number(r.distinctReporters) || 0);
    const reasons = (intel ? intel.warnings : []).map((w) => w.text);
    let level, title, headline;
    if (r.reports > 0 && distinct >= RED_MIN) {
      level = "red"; title = "Known scam"; headline = reportSummary(r, now);
    } else if (r.reports > 0 && distinct > 0) {
      level = "amber"; title = "Warning signs";
      headline = "Early warning: reported by " + distinct + (distinct === 1 ? " person" : " people") + " — needs more reports to confirm, treat with caution. " + reportSummary(r, now) + ".";
    } else if (reasons.length) {
      level = "amber"; title = "Warning signs"; headline = "No reports yet, but " + reasons[0].charAt(0).toLowerCase() + reasons[0].slice(1);
    } else {
      level = "grey"; title = "No reports yet";
      headline = intel && intel.sub === "helpline" ? "Official helpline number — no scam reports."
        : intel && intel.kind === "sms" ? "No reports yet for this sender. That doesn't mean it's safe — always check what the message asks you to do."
        : "No reports yet. That doesn't mean it's safe — scammers change numbers every few days.";
    }
    const notes = [];
    if (r.sample) notes.push("Includes SAMPLE demo reports.");
    if (r.disputes > 0) notes.push("The owner has disputed these reports (" + r.disputes + ") — under review.");
    return { level, title, headline, reasons, info: intel ? intel.info.map((x) => x.text) : [], advice: intel ? intel.advice : [], notes, reports: r.reports, distinctReporters: distinct };
  }

  // Message context -> who the sender pretends to be (for numbers found inside a pasted message)
  function inferClaim(text) {
    const s = String(text || "").toLowerCase();
    if (/\b(police|cbi|ed|trai|customs|court|narcotics|income tax|govt|government|cyber cell|arrest|aadhaar|uidai)\b|पुलिस|सरकार/.test(s)) return "govt";
    if (/\b(bank|sbi|hdfc|icici|axis|kotak|pnb|rbi|kyc|pan|account|debit card|credit card|netbanking|yono)\b|बैंक|खाता/.test(s)) return "bank";
    if (/\b(courier|parcel|delivery|fedex|dhl|bluedart|india post|shipment)\b/.test(s)) return "delivery";
    return "";
  }
  // phone numbers with a non-+91 country code inside a message (detector.extractIds only finds Indian ones)
  const FOREIGN_RE = /(^|[^\w+])((?:\+|00)(?!91)[1-9]\d{0,2}[\s-]?\d[\d\s-]{5,13}\d)(?!\d)/g;
  function extractForeign(text) {
    const out = [];
    for (const m of String(text || "").slice(0, 4000).matchAll(FOREIGN_RE)) {
      const n = normalize(m[2]);
      if (n && n.sub === "foreign" && !out.some((x) => x.value === n.value)) out.push({ ...n, raw: m[2], start: m.index + m[1].length, end: m.index + m[1].length + m[2].length });
    }
    return out.slice(0, 3);
  }

  // SAMPLE demo identifiers (clearly labelled as sample in the UI) so the Red tier can be demoed.
  const SAMPLE_IDS = {
    "phone:9000012345": { reports: 23, distinctReporters: 19, types: { kyc: 15, refund: 5, other: 3 }, daysAgo: 2, cities: ["Bengaluru", "Delhi", "Pune"] },
    "upi:sbi.kyc.refund@ybl": { reports: 12, distinctReporters: 10, types: { refund: 8, kyc: 4 }, daysAgo: 1, cities: ["Mumbai", "Hyderabad"] },
  };
  function sampleFor(n, now) {
    const s = n && SAMPLE_IDS[n.kind + ":" + n.value];
    if (!s) return null;
    const ref = now ? new Date(now).getTime() : Date.now();
    return { reports: s.reports, distinctReporters: s.distinctReporters, types: s.types, lastReportedAt: new Date(ref - s.daysAgo * 86400000).toISOString(), cities: s.cities, sample: true };
  }
  // combine a stored counter with sample data
  function mergeRep(stored, sample) {
    const a = stored || { reports: 0 };
    const types = Object.assign({}, a.types || {});
    if (sample) for (const [k, v] of Object.entries(sample.types || {})) types[k] = (types[k] || 0) + v;
    const cities = [...new Set([...(a.cities || []), ...((sample && sample.cities) || [])])];
    const last = [a.lastAt || a.lastReportedAt, sample && sample.lastReportedAt].filter(Boolean).sort().pop() || null;
    return {
      reports: (a.reports || 0) + (sample ? sample.reports : 0),
      distinctReporters: (a.distinctReporters || 0) + (sample ? sample.distinctReporters : 0),
      types, topType: topTypeOf(types), lastReportedAt: last, cities, disputes: a.disputes || 0, sample: !!sample,
    };
  }

  const api = { normalize, inspect, verdict, mask, relTime, reportSummary, inferClaim, extractForeign, sampleFor, mergeRep, topTypeOf, badgeOf, UPI_HANDLES, REPORT_TYPES, TYPE_LABEL, UPI_SAFETY, SMS_BANK_NOTE, RED_MIN, CLAIMS };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.IdIntel = api;
})(typeof window !== "undefined" ? window : globalThis);
