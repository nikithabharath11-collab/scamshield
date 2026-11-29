/*
 * ScamShield rule-based detector.
 * The SAME file runs in AWS Lambda (Node.js) and in the browser (offline mode),
 * so a verdict is always available even if the API is down.
 * Every signal is transparent: id, weight, plain-language reason (EN + HI) and the matched text.
 */
(function (root) {
  "use strict";

  // ---- Scam-pattern rules -------------------------------------------------
  // weight = how strongly this signal alone points to a scam (0-50).
  const RULES = [
    {
      id: "digital_arrest", type: "digital_arrest", weight: 45,
      re: [/digital\s*arrest/i, /\b(cbi|ncb|narcotics|enforcement directorate|customs officer|cyber cell|crime branch)\b/i,
           /(money\s*laundering|arrest\s*warrant|fir\s*(is\s*)?(registered|filed|lodged)|case\s*(is\s*)?registered\s*against)/i,
           /(video\s*call).{0,40}(police|cbi|officer|court|judge)/i, /(trai|dot).{0,40}(block|disconnect|suspend)/i,
           /डिजिटल\s*अरेस्ट|गिरफ्तार|मनी\s*लॉन्ड्रिंग/],
      en: "Pretends to be police / CBI / TRAI. Real agencies never 'arrest' or question you on a video call or ask for money.",
      hi: "पुलिस / CBI / TRAI बनकर डराना। असली एजेंसियाँ वीडियो कॉल पर 'गिरफ्तार' नहीं करतीं, न पैसे माँगती हैं।",
    },
    {
      id: "kyc_block", type: "kyc", weight: 35,
      re: [/\b(kyc|pan|aadhaar|aadhar|e-?kyc)\b.{0,50}(update|expire|expired|expiring|block|blocked|suspend|suspended|deactivat|verif|pending|link)/i,
           /(account|a\/c|yono|netbanking|sim).{0,40}(will\s*be\s*)?(blocked|suspended|deactivated|closed|frozen)/i,
           /केवाईसी|kyc\s*अपडेट|खाता.{0,20}(बंद|ब्लॉक)|पैन.{0,20}(बंद|ब्लॉक|अपडेट)/],
      en: "Threatens that your KYC / PAN / account will be blocked. Banks never ask you to update KYC through an SMS link.",
      hi: "KYC / PAN / खाता बंद होने की धमकी। बैंक SMS लिंक से KYC अपडेट नहीं करवाते।",
    },
    {
      id: "electricity", type: "electricity", weight: 40,
      re: [/(electricity|bijli|power|light|bescom|msedcl|mseb|tneb|bses|tata power|adani electricity|discom).{0,80}(disconnect|cut|cutoff|cut-off|tonight|9[:.]30|not\s*(been\s*)?updated|previous\s*month)/i,
           /बिजली.{0,40}(कट|काट|बंद|डिस्कनेक्ट)/],
      en: "Says your electricity will be cut tonight. Power companies don't send personal mobile numbers to call or links to pay.",
      hi: "आज रात बिजली कटने की बात। बिजली कंपनी निजी नंबर पर कॉल करने या लिंक से भुगतान को नहीं कहती।",
    },
    {
      id: "parcel_customs", type: "parcel", weight: 35,
      re: [/(parcel|courier|package|shipment|consignment|india\s*post|speed\s*post|fedex|dhl|bluedart).{0,80}(held|on\s*hold|pending|undeliver|incomplete\s*address|update\s*(your\s*)?address|customs|duty|fee|seized|illegal|drugs|redeliver)/i,
           /(पार्सल|कूरियर).{0,40}(रुका|रोका|कस्टम|पता)/],
      en: "Fake parcel / customs alert asking you to pay a small fee or 'update address' through a link.",
      hi: "नकली पार्सल / कस्टम संदेश — लिंक से छोटी फीस भरने या 'पता अपडेट' करने को कहता है।",
    },
    {
      id: "upi_collect", type: "upi", weight: 45,
      re: [/(collect\s*request|payment\s*request|request\s*money|approve\s*(the\s*)?request)/i,
           /(scan|enter|use).{0,30}(qr|upi\s*pin|pin).{0,40}(receive|get|credit|refund|cashback|claim)/i,
           /(receive|get|claim).{0,30}(money|amount|payment|refund|cashback).{0,40}(enter|scan).{0,20}(pin|qr)/i,
           /पिन\s*डाल.{0,30}(पैसे|रिफंड)|पैसे\s*पाने\s*के\s*लिए/],
      en: "UPI trick: you NEVER need to scan a QR or enter your UPI PIN to RECEIVE money. PIN is only for sending.",
      hi: "UPI चाल: पैसे पाने के लिए कभी QR स्कैन या UPI PIN डालने की ज़रूरत नहीं होती। PIN सिर्फ़ भेजने के लिए है।",
    },
    {
      id: "lottery_prize", type: "lottery", weight: 35,
      re: [/(lottery|lucky\s*draw|you\s*(have\s*)?won|winner|jackpot|kbc|kaun\s*banega|prize\s*money|congratulations.{0,30}(won|selected|reward))/i,
           /(reward\s*points?).{0,40}(expire|expiring|redeem)/i, /(लॉटरी|इनाम|आप\s*जीत|बधाई)/],
      en: "Promises a lottery / prize / reward you never entered for. Real prizes never ask for a 'processing fee'.",
      hi: "ऐसी लॉटरी / इनाम का वादा जिसमें आपने हिस्सा ही नहीं लिया। असली इनाम 'प्रोसेसिंग फीस' नहीं माँगता।",
    },
    {
      id: "job_task", type: "job", weight: 40,
      re: [/(work\s*from\s*home|part[\s-]*time\s*(job|work)|daily\s*(income|earning|salary)|earn\s*(rs\.?|₹|inr)?\s*\d[\d,]*.{0,20}(day|daily|per|week|hour))/i,
           /(like|subscribe).{0,20}(youtube|videos|posts)|rate\s*(hotels|products|movies)|google\s*reviews?.{0,20}(earn|pay)|telegram.{0,30}(task|job|group)|prepaid\s*task|per\s*task/i,
           /(घर\s*बैठे|पार्ट\s*टाइम).{0,30}(कमाएं|कमाई|नौकरी)/],
      en: "Easy-money job / 'task' offer (like videos, rate hotels). These end with you paying a 'deposit' you never get back.",
      hi: "आसान कमाई वाली नौकरी / 'टास्क' (वीडियो लाइक, होटल रेटिंग)। अंत में 'डिपॉज़िट' माँगा जाता है जो वापस नहीं मिलता।",
    },
    {
      id: "refund", type: "refund", weight: 25,
      re: [/(refund|reversal|excess\s*(amount|payment)|wrong(ly)?\s*(sent|transferred|credited)|by\s*mistake|income\s*tax\s*refund|cashback\s*of)/i, /(रिफंड|गलती\s*से\s*(भेज|ट्रांसफर))/],
      en: "Fake refund / 'sent by mistake' story to make you send money back or share details.",
      hi: "नकली रिफंड / 'गलती से भेजा' कहानी — ताकि आप पैसे लौटाएँ या जानकारी दें।",
    },
    {
      id: "investment", type: "investment", weight: 30,
      re: [/(guaranteed\s*returns?|double\s*(your\s*)?money|stock\s*(market\s*)?tips|ipo\s*allot|trading\s*(group|app|platform)|crypto|forex|\d+\s*%\s*(daily|weekly|monthly)\s*(returns?|profit))/i, /(पैसा\s*डबल|गारंटीड\s*रिटर्न)/],
      en: "Unrealistic investment promise (guaranteed / double returns, trading tips group).",
      hi: "अवास्तविक निवेश वादा (गारंटीड / दोगुना रिटर्न, ट्रेडिंग टिप्स ग्रुप)।",
    },
    {
      id: "loan", type: "loan", weight: 25,
      re: [/(instant\s*loan|pre[\s-]*approved\s*loan|loan\s*(approved|sanctioned)).{0,60}(no\s*documents?|without\s*(documents?|cibil)|processing\s*fee|click|download)/i, /(बिना\s*दस्तावेज़?).{0,20}लोन/],
      en: "Instant loan with 'no documents' — often a fake app that steals your contacts and photos.",
      hi: "'बिना दस्तावेज़' तुरंत लोन — अक्सर नकली ऐप जो आपके कॉन्टैक्ट और फोटो चुरा लेता है।",
    },
    {
      id: "otp_ask", type: null, weight: 40,
      re: [/(share|send|tell|forward|provide|give|read\s*out|batao|bataye|bataiye|bhejo|bhejiye|bhej\s*do).{0,25}\b(otp|one\s*time\s*password|upi\s*pin|atm\s*pin|cvv|m-?pin)\b/i,
           /\b(otp|upi\s*pin|cvv|m-?pin)\b.{0,25}(share|send|tell|batao|bataye|bhejo|bhejiye|bhej\s*do)/i,
           /(ओटीपी|OTP|पिन).{0,20}(बताएं|बताइए|बताओ|भेजें|भेजो|शेयर)/],
      negate: /(do\s*not|don'?t|never|not\s*to|mat|na\s*karein|na\s*kare|कभी\s*न|न\s*करें|मत)\s*\S*\s*$/i,
      en: "Asks you to share an OTP / PIN / CVV. No bank, company or officer will ever ask for these.",
      hi: "OTP / PIN / CVV बताने को कहता है। कोई बैंक, कंपनी या अधिकारी कभी ये नहीं माँगता।",
    },
    {
      id: "personal_info", type: null, weight: 30,
      re: [/(share|send|update|enter|provide|fill).{0,30}(bank\s*details|account\s*number|card\s*(number|details)|debit\s*card|credit\s*card|atm\s*pin|net\s*banking\s*password|password)/i],
      en: "Asks for bank / card details or passwords.",
      hi: "बैंक / कार्ड विवरण या पासवर्ड माँगता है।",
    },
    {
      id: "remote_app", type: null, weight: 45,
      re: [/\.apk\b/i, /\b(anydesk|teamviewer|quick\s*support|rustdesk|airdroid|screen\s*shar(e|ing))\b/i, /(download|install).{0,20}(this|the|our)?\s*(app|apk|application).{0,30}(link|below|here|from)/i],
      en: "Asks you to install an app / APK or screen-sharing tool. This can give fraudsters full control of your phone.",
      hi: "ऐप / APK या स्क्रीन-शेयरिंग टूल इंस्टॉल करने को कहता है — इससे ठग आपका फ़ोन पूरा नियंत्रित कर सकते हैं।",
    },
    {
      id: "call_number", type: null, weight: 15,
      re: [/(call|contact|whatsapp|dial|sampark)\s*(us\s*)?(on|at|immediately|now|karein)?\s*:?\s*\+?\d[\d\s-]{9,13}/i, /(customer\s*care|helpline|officer).{0,20}\+?\d[\d\s-]{9,13}/i,
           /(कॉल|संपर्क|फ़ोन|फोन).{0,25}\d{10}|\d{10}.{0,10}(पर\s*)?(कॉल|संपर्क)/],
      en: "Asks you to call a personal mobile number. Official helplines are listed on official websites, not in random SMS.",
      hi: "निजी मोबाइल नंबर पर कॉल करने को कहता है। आधिकारिक हेल्पलाइन आधिकारिक वेबसाइट पर होती है, किसी SMS में नहीं।",
    },
    {
      id: "advance_fee", type: null, weight: 25,
      re: [/(processing|registration|clearance|delivery|security|verification|activation|customs|gst)\s*(fee|fees|charge|charges|deposit|amount)/i, /(शुल्क|फीस).{0,15}(जमा|भरें|भेजें)/],
      en: "Asks you to pay a small 'fee' first to get something bigger. Classic advance-fee trick.",
      hi: "बड़ा फ़ायदा पाने के लिए पहले छोटी 'फीस' माँगता है — पुरानी ठगी चाल।",
    },
    {
      id: "urgency", type: null, weight: 15,
      re: [/\b(urgent|urgently|immediately|asap|act\s*now|last\s*(chance|warning|reminder|date\s*today)|final\s*(notice|warning))\b/i,
           /within\s*\d+\s*(hours?|hrs?|minutes?|mins?)/i, /\b(today|tonight)\b.{0,20}(only|itself|before|by)/i,
           /\b(turant|jaldi|abhi\s*turant)\b|तुरंत|जल्दी|आज\s*ही|अंतिम\s*चेतावनी/i],
      en: "Creates panic and a short deadline so you act before you think.",
      hi: "डर और कम समय का दबाव बनाता है ताकि आप सोचे बिना कदम उठाएँ।",
    },
  ];

  // ---- Link analysis --------------------------------------------------------
  const SHORTENERS = ["bit.ly", "tinyurl.com", "cutt.ly", "is.gd", "t.ly", "rb.gy", "shorturl.at", "tiny.cc", "goo.gl", "ow.ly", "s.id", "rebrand.ly", "t.co", "bitly.ws", "shrtco.de", "v.gd", "u.to", "clck.ru", "qr.ae"];
  const RISKY_TLDS = ["xyz", "top", "click", "live", "icu", "shop", "buzz", "rest", "cyou", "vip", "info", "online", "site", "fun", "monster", "sbs", "cfd", "lol", "win", "loan", "work", "support", "apk"];
  const OFFICIAL = {
    sbi: ["sbi.co.in", "onlinesbi.sbi", "sbi.bank.in", "yonosbi.sbi"], hdfc: ["hdfcbank.com", "hdfc.bank.in"], icici: ["icicibank.com", "icici.bank.in"],
    axis: ["axisbank.com", "axis.bank.in"], kotak: ["kotak.com"], paytm: ["paytm.com"], phonepe: ["phonepe.com"], gpay: ["pay.google.com"],
    amazon: ["amazon.in", "amazon.com"], flipkart: ["flipkart.com"], indiapost: ["indiapost.gov.in"], uidai: ["uidai.gov.in"],
    incometax: ["incometax.gov.in"], npci: ["npci.org.in"], airtel: ["airtel.in"], jio: ["jio.com"], bescom: ["bescom.co.in", "bescom.karnataka.gov.in"],
    epfo: ["epfindia.gov.in"], irctc: ["irctc.co.in"], fedex: ["fedex.com"], dhl: ["dhl.com"], bluedart: ["bluedart.com"],
  };
  const URL_RE = /\b((?:https?:\/\/|www\.)[^\s<>"']+|(?:[a-z0-9-]+\.)+(?:[a-z]{2,24})(?:\/[^\s<>"']*)?)/gi;

  function hostOf(u) {
    let s = u.replace(/^[("'[]+/, "").replace(/[)"'.,!?\]]+$/, "");
    if (!/^https?:\/\//i.test(s)) s = "http://" + s;
    try { return { url: s, host: new URL(s).hostname.toLowerCase(), https: /^https:/i.test(u) }; } catch { return null; }
  }
  const endsWithDomain = (host, d) => host === d || host.endsWith("." + d);

  function analyzeLinks(text) {
    const found = [];
    const seen = new Set();
    for (const m of text.matchAll(URL_RE)) {
      const raw = m[0];
      if (/^\d+(\.\d+)*$/.test(raw) || /@/.test(text.slice(Math.max(0, m.index - 1), m.index))) continue; // skip numbers / emails / UPI
      if (!/[a-z]/i.test(raw.split("/")[0])) { if (!/^(https?:\/\/)?\d+\.\d+\.\d+\.\d+/.test(raw)) continue; }
      const h = hostOf(raw);
      if (!h || seen.has(h.host) || !h.host.includes(".")) continue;
      seen.add(h.host);
      const tld = h.host.split(".").pop();
      const flags = [];
      const isGov = endsWithDomain(h.host, "gov.in") || endsWithDomain(h.host, "nic.in");
      const official = isGov || Object.values(OFFICIAL).some((ds) => ds.some((d) => endsWithDomain(h.host, d)));
      if (SHORTENERS.some((d) => endsWithDomain(h.host, d))) flags.push("shortener");
      if (/^\d+\.\d+\.\d+\.\d+$/.test(h.host)) flags.push("ip");
      if (h.host.includes("xn--")) flags.push("punycode");
      if (!official && RISKY_TLDS.includes(tld)) flags.push("risky_tld");
      if (!official) {
        const flat = h.host.replace(/[-.]/g, "");
        const brand = Object.keys(OFFICIAL).find((b) => flat.includes(b));
        if (brand) flags.push("lookalike:" + brand);
      }
      if (/\.apk(\b|$)/i.test(h.url)) flags.push("apk");
      if (!official && (h.host.match(/-/g) || []).length >= 2) flags.push("many_hyphens");
      found.push({ text: raw, host: h.host, official, flags });
    }
    return found;
  }

  const LINK_SIGNALS = {
    shortener: { w: 20, en: "Uses a short link that hides the real website.", hi: "छोटा लिंक इस्तेमाल करता है जो असली वेबसाइट छिपाता है।" },
    ip: { w: 30, en: "Link is a raw IP address, not a real website name.", hi: "लिंक वेबसाइट नाम नहीं, सीधा IP पता है।" },
    punycode: { w: 30, en: "Link uses look-alike characters to imitate a real site.", hi: "लिंक असली साइट जैसे दिखने वाले अक्षरों का उपयोग करता है।" },
    risky_tld: { w: 20, en: "Website ending (.xyz, .top, .click…) is commonly used by scam sites.", hi: "वेबसाइट का अंत (.xyz, .top, .click…) अक्सर ठगी साइटों में होता है।" },
    lookalike: { w: 35, en: "Fake look-alike of a real brand's website", hi: "असली ब्रांड की वेबसाइट की नकल" },
    apk: { w: 45, en: "Link downloads an Android app (.apk) from outside the Play Store.", hi: "लिंक Play Store के बाहर से Android ऐप (.apk) डाउनलोड करता है।" },
    many_hyphens: { w: 10, en: "Odd website name with many hyphens.", hi: "कई हाइफ़न वाला अजीब वेबसाइट नाम।" },
  };

  const UPI_ID_RE = /\b[a-z0-9._-]{2,}@(?:ok)?(?:ybl|upi|paytm|ibl|axl|sbi|icici|hdfcbank|apl|kotak|axisbank|oksbi|okaxis|okhdfcbank|okicici|freecharge|airtel|jio|waicici|yesbank|pthdfc|ptsbi|ptyes|ptaxis)\b/i;

  // ---- Main -----------------------------------------------------------------
  function analyze(input) {
    const text = String(input || "").slice(0, 4000);
    const signals = [];
    const add = (id, type, weight, en, hi, match) => signals.push({ id, type, weight, en, hi, match: match ? String(match).slice(0, 80) : null });

    for (const r of RULES) {
      for (const re of r.re) {
        const m = text.match(re);
        if (!m) continue;
        if (r.negate && r.negate.test(text.slice(Math.max(0, m.index - 25), m.index))) continue;
        add(r.id, r.type, r.weight, r.en, r.hi, m[0]);
        break; // each rule counts once
      }
    }

    const links = analyzeLinks(text);
    const linkFlagsSeen = new Set();
    for (const l of links) {
      for (const f of l.flags) {
        const [k, brand] = f.split(":");
        if (linkFlagsSeen.has(k)) continue;
        linkFlagsSeen.add(k);
        const s = LINK_SIGNALS[k];
        add("link_" + k, k === "apk" ? "apk" : null, s.w, brand ? s.en + " (" + brand.toUpperCase() + "): " + l.host : s.en, brand ? s.hi + " (" + brand.toUpperCase() + "): " + l.host : s.hi, l.text);
      }
    }
    const unknownLinks = links.filter((l) => !l.official);
    if (unknownLinks.length && signals.length && !linkFlagsSeen.size) {
      add("link_unknown", null, 10, "Contains a link to an unknown website together with other warning signs.", "अन्य चेतावनी संकेतों के साथ अनजान वेबसाइट का लिंक।", unknownLinks[0].text);
    }

    const upi = text.match(UPI_ID_RE);
    if (upi && /(pay|send|transfer|fee|charge|deposit|refund|bhej|भेज|शुल्क)/i.test(text)) {
      add("upi_id_pay", "upi", 20, "Asks you to pay a personal UPI ID (" + upi[0] + "). Government offices and companies don't collect fees this way.", "निजी UPI ID (" + upi[0] + ") पर भुगतान माँगता है। सरकारी दफ़्तर/कंपनियाँ ऐसे फीस नहीं लेतीं।", upi[0]);
    }

    // score: strongest signal counts fully, the rest add with diminishing weight
    const sorted = [...signals].sort((a, b) => b.weight - a.weight);
    let score = 0;
    sorted.forEach((s, i) => { score += i === 0 ? s.weight : s.weight * 0.7; });
    if (sorted.length >= 3) score += 10;
    score = Math.min(100, Math.round(score));

    const verdict = score >= 60 ? "scam" : score >= 25 ? "suspicious" : "safe";
    const typed = sorted.find((s) => s.type);
    const scamType = typed ? typed.type : signals.some((s) => s.id.startsWith("link_")) ? "phishing_link" : verdict === "safe" ? null : "other";

    const officialOnly = links.length > 0 && links.every((l) => l.official);
    return {
      verdict, score, scamType, signals: sorted,
      links: links.map((l) => ({ host: l.host, official: l.official, flags: l.flags })),
      officialLinksOnly: officialOnly,
      advice: adviceFor(verdict, scamType, signals),
      engine: "rules-v1",
    };
  }

  function adviceFor(verdict, type, signals) {
    const ids = new Set(signals.map((s) => s.id));
    const a = [];
    const push = (en, hi) => a.push({ en, hi });
    if (verdict === "safe") {
      push("No common scam signs found. Still: never share OTP / PIN, and open your bank's app directly instead of links.", "आम ठगी संकेत नहीं मिले। फिर भी OTP / PIN कभी न बताएं, लिंक के बजाय सीधे बैंक का ऐप खोलें।");
      return a;
    }
    push("Do NOT click the link, call the number, or reply.", "लिंक पर क्लिक न करें, नंबर पर कॉल न करें, जवाब न दें।");
    push("Never share OTP, UPI PIN, CVV or passwords — with anyone.", "OTP, UPI PIN, CVV या पासवर्ड कभी किसी को न बताएं।");
    if (type === "digital_arrest") push("Hang up. Police/CBI never do 'digital arrest' on video call. Talk to family, then call 1930.", "कॉल काटें। पुलिस/CBI वीडियो कॉल पर 'डिजिटल अरेस्ट' नहीं करती। परिवार से बात करें, फिर 1930 पर कॉल करें।");
    if (type === "kyc" || type === "electricity") push("Check directly: open your bank / electricity board's official app or website, or visit the branch.", "सीधे जाँचें: बैंक / बिजली विभाग का आधिकारिक ऐप या वेबसाइट खोलें, या शाखा जाएँ।");
    if (type === "upi" || ids.has("upi_collect")) push("Decline any UPI collect request you didn't start. Receiving money never needs your PIN.", "जो UPI कलेक्ट रिक्वेस्ट आपने शुरू नहीं की, उसे अस्वीकार करें। पैसे पाने में PIN नहीं लगता।");
    if (ids.has("remote_app") || ids.has("link_apk")) push("Don't install the app. If you already did: switch off mobile data, uninstall it, and call your bank.", "ऐप इंस्टॉल न करें। अगर कर लिया है: मोबाइल डेटा बंद करें, ऐप हटाएँ, बैंक को कॉल करें।");
    push("Report the number/message on Sanchar Saathi → Chakshu (sancharsaathi.gov.in).", "नंबर/संदेश को संचार साथी → चक्षु (sancharsaathi.gov.in) पर रिपोर्ट करें।");
    push("Lost money? Call 1930 immediately (the first hours matter) or file at cybercrime.gov.in.", "पैसे गए? तुरंत 1930 पर कॉल करें (शुरुआती घंटे अहम हैं) या cybercrime.gov.in पर शिकायत करें।");
    return a;
  }

  const SCAM_TYPES = ["kyc", "electricity", "parcel", "upi", "lottery", "job", "refund", "digital_arrest", "investment", "loan", "phishing_link", "apk", "other"];
  const api = { analyze, analyzeLinks, SCAM_TYPES, RULES };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.Detector = api;
})(typeof window !== "undefined" ? window : globalThis);
