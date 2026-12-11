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
      id: "fastag_challan", type: "fastag", weight: 68,
      re: [/(fastag|fas\s*tag|fast\s*tag).{0,80}(deactivat|blocked|block|suspend|blacklist|penalty|seize|seized)/i,
           /(deactivat|blocked|penalty|blacklist|seize).{0,50}(fastag|fas\s*tag|fast\s*tag)/i,
           /(e-?challan|traffic\s*challan|pending\s*challan|toll\s*(penalty|fine|plaza\s*fine)).{0,70}(pay\s*now|unpaid|penalty|bit\.ly|within\s*\d+)/i,
           /(toll|fastag|fas\s*tag).{0,40}(penalty|fine).{0,40}(pay|recharge|link|http|bit\.ly)/i,
           /फास्टैग.{0,40}(बंद|जुर्माना|ब्लॉक)|चालान.{0,40}(जुर्माना|तुरंत\s*भुगतान)/],
      en: "FASTag, toll or challan threat with a penalty and a payment demand. Real issuers do not collect fines through a random SMS link.",
      hi: "FASTag, टोल या चालान की जुर्माने वाली धमकी और भुगतान की माँग। असली विभाग बेतरतीब SMS लिंक से जुर्माना नहीं वसूलते।",
    },
    {
      id: "job_task", type: "job", weight: 65,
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
      re: [/(stock\s*(market\s*)?tips|ipo\s*allot|trading\s*(group|app|platform)|crypto|forex|\d+\s*%\s*(daily|weekly|monthly)\s*(returns?|profit))/i, /(पैसा\s*डबल|गारंटीड\s*रिटर्न)/],
      en: "Unrealistic investment promise (trading tips group, crypto or forex 'sure' scheme).",
      hi: "अवास्तविक निवेश वादा (ट्रेडिंग टिप्स ग्रुप, क्रिप्टो या फॉरेक्स की 'पक्की' स्कीम)।",
    },
    {
      id: "investment_guarantee", type: "investment", weight: 72,
      re: [/guaranteed\s+returns?/i,
           /guaranteed?.{0,24}\d+\s*%/i,
           /\d+\s*%.{0,24}guaranteed?/i,
           /(double|triple)\s*(your\s*)?(money|investment|capital)/i],
      negate: /\b(not|never|no|aren'?t|isn'?t|cannot|can't)\s+$/i,
      en: "Promises guaranteed or doubled returns. Real banks and SEBI-registered firms never promise a sure profit.",
      hi: "गारंटीड या दोगुने रिटर्न का वादा। असली बैंक और SEBI-पंजीकृत संस्थाएँ पक्का मुनाफा नहीं वादा करतीं।",
    },
    {
      id: "loan", type: "loan", weight: 25,
      re: [/(instant\s*loan|pre[\s-]*approved\s*loan|loan\s*(approved|sanctioned)).{0,60}(no\s*documents?|without\s*(documents?|cibil)|processing\s*fee|click|download)/i, /(बिना\s*दस्तावेज़?).{0,20}लोन/],
      en: "Instant loan with 'no documents' — often a fake app that steals your contacts and photos.",
      hi: "'बिना दस्तावेज़' तुरंत लोन — अक्सर नकली ऐप जो आपके कॉन्टैक्ट और फोटो चुरा लेता है।",
    },
    {
      id: "otp_ask", type: "otp", weight: 72,
      re: [/(share|send|tell|forward|provide|give|read\s*out|batao|bataye|bataiye|bhejo|bhejiye|bhej\s*do).{0,30}\b(otp|one[\s-]*time\s*(?:password|pin|code)|upi\s*pin|atm\s*pin|cvv|m-?pin|6[\s-]*digit(?:\s*(?:code|otp|pin))?|verification\s*code)\b/i,
           /\b(otp|upi\s*pin|cvv|m-?pin|6[\s-]*digit(?:\s*(?:code|otp|pin))?|verification\s*code)\b.{0,30}(share|send|tell|forward|batao|bataye|bhejo|bhejiye|bhej\s*do)/i,
           /(share|send|tell|forward|give|read).{0,40}(code\s*(?:you|that|which|i)\s*(?:receive|received|got|get|just|sent)|(?:the\s+)?code\s+you\s+receive)/i,
           /(6[\s-]*digit(?:\s*(?:code|otp|pin))?|verification\s*code|one[\s-]*time\s*(?:password|code|pin)).{0,70}(forward|share|send|tell|give|read|batao|bhej)/i,
           /\b(hdfc|sbi|icici|axis|kotak|pnb|bob|paytm|phonepe|gpay|google\s*pay|yono)\b[\s\S]{0,180}?(share|send|tell|forward|give|read)[\s\S]{0,40}?(otp|one[\s-]*time|(?:6[\s-]*digit\s*)?code|pin|cvv)/i,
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

  // ---- Kannada (kn) + Tamil (ta): extra keyword patterns and reasons -------
  // No \b here: JS word boundaries don't work with Indic scripts.
  const LOCAL = {
    digital_arrest: { re: [/ಡಿಜಿಟಲ್\s*ಅರೆಸ್ಟ್|ಡಿಜಿಟಲ್\s*ಬಂಧನ|ಬಂಧಿಸಲಾಗುವುದು|ಅಕ್ರಮ\s*ಹಣ\s*ವರ್ಗಾವಣೆ/, /டிஜிட்டல்\s*அரெஸ்ட்|டிஜிட்டல்\s*கைது|கைது\s*செய்ய(ப்படுவீர்கள்|ப்படும்)?|பணமோசடி\s*வழக்கு/],
      kn: "ಪೊಲೀಸ್ / CBI / TRAI ಎಂದು ಹೆದರಿಸುವುದು. ನಿಜವಾದ ಸಂಸ್ಥೆಗಳು ವೀಡಿಯೊ ಕರೆಯಲ್ಲಿ 'ಬಂಧಿಸುವುದಿಲ್ಲ', ಹಣವನ್ನೂ ಕೇಳುವುದಿಲ್ಲ.",
      ta: "காவல்துறை / CBI / TRAI போல நடித்து பயமுறுத்துதல். உண்மையான அமைப்புகள் வீடியோ அழைப்பில் 'கைது' செய்யாது, பணமும் கேட்காது." },
    kyc_block: { re: [/ಕೆವೈಸಿ|ಖಾತೆ.{0,30}(ಬ್ಲಾಕ್|ಸ್ಥಗಿತ|ನಿರ್ಬಂಧ)|ಪ್ಯಾನ್.{0,30}(ಅಪ್‌?ಡೇಟ್|ಬ್ಲಾಕ್)/, /கேஒய்சி|கணக்கு.{0,30}(முடக்க|தடை|பிளாக்|நிறுத்த)|பான்.{0,30}(புதுப்பி|அப்டேட்)/],
      kn: "ನಿಮ್ಮ KYC / PAN / ಖಾತೆ ಬ್ಲಾಕ್ ಆಗುತ್ತದೆ ಎಂಬ ಬೆದರಿಕೆ. ಬ್ಯಾಂಕ್‌ಗಳು SMS ಲಿಂಕ್ ಮೂಲಕ KYC ಅಪ್‌ಡೇಟ್ ಮಾಡಿಸುವುದಿಲ್ಲ.",
      ta: "உங்கள் KYC / PAN / கணக்கு முடக்கப்படும் என்று மிரட்டல். வங்கிகள் SMS இணைப்பு மூலம் KYC புதுப்பிக்கச் சொல்லாது." },
    electricity: { re: [/(ವಿದ್ಯುತ್|ಕರೆಂಟ್|ಬೆಸ್ಕಾಂ).{0,60}(ಕಡಿತ|ಸ್ಥಗಿತ|ಕಟ್)/, /(மின்சார|மின்\s*இணைப்பு|கரண்ட்).{0,60}(துண்டி|நிறுத்த|கட்)/],
      kn: "ಇಂದು ರಾತ್ರಿ ವಿದ್ಯುತ್ ಕಡಿತ ಎಂಬ ಸಂದೇಶ. ವಿದ್ಯುತ್ ಕಂಪನಿಗಳು ಖಾಸಗಿ ನಂಬರ್‌ಗೆ ಕರೆ ಮಾಡಲು ಅಥವಾ ಲಿಂಕ್ ಮೂಲಕ ಪಾವತಿಸಲು ಹೇಳುವುದಿಲ್ಲ.",
      ta: "இன்று இரவு மின் இணைப்பு துண்டிக்கப்படும் என்ற செய்தி. மின் வாரியம் தனிப்பட்ட எண்ணை அழைக்கவோ இணைப்பில் பணம் செலுத்தவோ சொல்லாது." },
    parcel_customs: { re: [/(ಪಾರ್ಸೆಲ್|ಕೊರಿಯರ್).{0,40}(ತಡೆ|ಹಿಡಿದಿಡ|ಕಸ್ಟಮ್ಸ್|ವಿಳಾಸ)/, /(பார்சல்|கூரியர்).{0,40}(நிறுத்த|சுங்க|முகவரி|கட்டணம்)/],
      kn: "ನಕಲಿ ಪಾರ್ಸೆಲ್ / ಕಸ್ಟಮ್ಸ್ ಸಂದೇಶ — ಲಿಂಕ್ ಮೂಲಕ ಸಣ್ಣ ಶುಲ್ಕ ಕಟ್ಟಲು ಅಥವಾ 'ವಿಳಾಸ ಅಪ್‌ಡೇಟ್' ಮಾಡಲು ಹೇಳುತ್ತದೆ.",
      ta: "போலி பார்சல் / சுங்க செய்தி — இணைப்பில் சிறிய கட்டணம் செலுத்த அல்லது 'முகவரி புதுப்பிக்க' சொல்கிறது." },
    upi_collect: { re: [/ಪಿನ್.{0,30}(ಹಾಕಿ|ನಮೂದಿಸಿ).{0,30}(ಹಣ|ರೀಫಂಡ್)|ಹಣ\s*ಪಡೆಯಲು.{0,30}(ಪಿನ್|ಸ್ಕ್ಯಾನ್)/, /பின்.{0,30}(உள்ளிட|போட).{0,30}(பணம்|ரீஃபண்ட்)|பணம்\s*பெற.{0,30}(பின்|ஸ்கேன்)/],
      kn: "UPI ತಂತ್ರ: ಹಣ ಪಡೆಯಲು QR ಸ್ಕ್ಯಾನ್ ಅಥವಾ UPI PIN ಹಾಕುವ ಅಗತ್ಯವೇ ಇಲ್ಲ. PIN ಕೇವಲ ಹಣ ಕಳುಹಿಸಲು.",
      ta: "UPI தந்திரம்: பணம் பெற QR ஸ்கேன் அல்லது UPI PIN தேவையே இல்லை. PIN அனுப்புவதற்கு மட்டுமே." },
    lottery_prize: { re: [/ಲಾಟರಿ|ಬಹುಮಾನ\s*(ಗೆದ್ದ|ಮೊತ್ತ)|ನೀವು\s*ಗೆದ್ದಿದ್ದೀರಿ/, /லாட்டரி|பரிசு\s*(தொகை|வென்ற)|நீங்கள்\s*வென்றுள்ளீர்கள்/],
      kn: "ನೀವು ಭಾಗವಹಿಸದ ಲಾಟರಿ / ಬಹುಮಾನದ ಭರವಸೆ. ನಿಜವಾದ ಬಹುಮಾನಕ್ಕೆ 'ಪ್ರೊಸೆಸಿಂಗ್ ಶುಲ್ಕ' ಬೇಕಿಲ್ಲ.",
      ta: "நீங்கள் பங்கேற்காத லாட்டரி / பரிசு வாக்குறுதி. உண்மையான பரிசுக்கு 'செயலாக்க கட்டணம்' தேவையில்லை." },
    job_task: { re: [/(ಮನೆಯಿಂದಲೇ|ಪಾರ್ಟ್\s*ಟೈಮ್).{0,40}(ಗಳಿಸಿ|ಸಂಪಾದಿಸಿ|ಕೆಲಸ|ಉದ್ಯೋಗ)|ದಿನಕ್ಕೆ.{0,20}(ಗಳಿಸಿ|ಸಂಪಾದನೆ)/, /(வீட்டிலிருந்தே|பகுதி\s*நேர).{0,40}(சம்பாதி|வேலை)|தினமும்.{0,20}சம்பாதி/],
      kn: "ಸುಲಭ ಗಳಿಕೆಯ ಕೆಲಸ / 'ಟಾಸ್ಕ್' ಆಫರ್ (ವೀಡಿಯೊ ಲೈಕ್, ಹೋಟೆಲ್ ರೇಟಿಂಗ್). ಕೊನೆಗೆ ವಾಪಸ್ ಬಾರದ 'ಠೇವಣಿ' ಕೇಳುತ್ತಾರೆ.",
      ta: "எளிதாக சம்பாதிக்கும் வேலை / 'டாஸ்க்' (வீடியோ லைக், ஹோட்டல் மதிப்பீடு). கடைசியில் திரும்ப வராத 'டெபாசிட்' கேட்பார்கள்." },
    refund: { re: [/ರೀಫಂಡ್|ತಪ್ಪಾಗಿ.{0,20}(ಕಳುಹಿಸ|ಹಾಕಿ|ವರ್ಗಾ)/, /ரீஃபண்ட்|தவறுதலாக.{0,20}(அனுப்ப|மாற்ற)/],
      kn: "ನಕಲಿ ರೀಫಂಡ್ / 'ತಪ್ಪಾಗಿ ಕಳುಹಿಸಿದೆ' ಕಥೆ — ನೀವು ಹಣ ವಾಪಸ್ ಕಳುಹಿಸಲಿ ಅಥವಾ ಮಾಹಿತಿ ನೀಡಲಿ ಎಂದು.",
      ta: "போலி ரீஃபண்ட் / 'தவறுதலாக அனுப்பினேன்' கதை — நீங்கள் பணம் திருப்பி அனுப்ப அல்லது விவரங்கள் தர." },
    investment: { re: [/ಹಣ\s*ದ್ವಿಗುಣ|ಖಚಿತ\s*ಲಾಭ|ಗ್ಯಾರಂಟಿ\s*ರಿಟರ್ನ್/, /பணம்\s*இரட்டிப்பு|உத்தரவாத\s*(லாபம்|வருமானம்)/],
      kn: "ಅವಾಸ್ತವಿಕ ಹೂಡಿಕೆ ಭರವಸೆ (ಖಚಿತ / ದ್ವಿಗುಣ ಲಾಭ, ಟ್ರೇಡಿಂಗ್ ಟಿಪ್ಸ್ ಗುಂಪು).",
      ta: "நம்பமுடியாத முதலீட்டு வாக்குறுதி (உத்தரவாத / இரட்டிப்பு லாபம், டிரேடிங் டிப்ஸ் குழு)." },
    loan: { re: [/(ದಾಖಲೆ\s*ಇಲ್ಲದೆ|ತಕ್ಷಣದ?).{0,20}ಸಾಲ/, /(ஆவணம்\s*இல்லாமல்|உடனடி).{0,20}கடன்/],
      kn: "'ದಾಖಲೆ ಇಲ್ಲದೆ' ತಕ್ಷಣ ಸಾಲ — ಹೆಚ್ಚಾಗಿ ನಿಮ್ಮ ಸಂಪರ್ಕಗಳು ಮತ್ತು ಫೋಟೋ ಕದಿಯುವ ನಕಲಿ ಆ್ಯಪ್.",
      ta: "'ஆவணம் இல்லாமல்' உடனடி கடன் — பெரும்பாலும் உங்கள் தொடர்புகள், புகைப்படங்களைத் திருடும் போலி ஆப்." },
    otp_ask: { re: [/(ಒಟಿಪಿ|OTP|ಪಿನ್).{0,20}(ಹೇಳಿ|ತಿಳಿಸಿ|ಕಳುಹಿಸಿ|ಹಂಚಿಕೊಳ್ಳಿ|ಶೇರ್\s*ಮಾಡಿ)/, /(ஓடிபி|OTP|பின்).{0,20}(சொல்லுங்க|சொல்லவும்|அனுப்புங்க|அனுப்பவும்|பகிருங்க|பகிரவும்|ஷேர்\s*செய்யவும்)/],
      kn: "OTP / PIN / CVV ಹೇಳಲು ಕೇಳುತ್ತದೆ. ಯಾವ ಬ್ಯಾಂಕ್, ಕಂಪನಿ ಅಥವಾ ಅಧಿಕಾರಿಯೂ ಇವನ್ನು ಕೇಳುವುದಿಲ್ಲ.",
      ta: "OTP / PIN / CVV பகிரச் சொல்கிறது. எந்த வங்கி, நிறுவனம் அல்லது அதிகாரியும் இவற்றைக் கேட்க மாட்டார்கள்." },
    personal_info: { re: [/(ಬ್ಯಾಂಕ್\s*ವಿವರ|ಖಾತೆ\s*ಸಂಖ್ಯೆ|ಕಾರ್ಡ್\s*ವಿವರ|ಪಾಸ್‌?ವರ್ಡ್).{0,20}(ಕಳುಹಿಸಿ|ನೀಡಿ|ತಿಳಿಸಿ|ನಮೂದಿಸಿ)/, /(வங்கி\s*விவர|கணக்கு\s*எண்|கார்டு\s*விவர|கடவுச்சொல்).{0,20}(அனுப்பவும்|அனுப்புங்க|தரவும்|கொடுங்க|உள்ளிடவும்)/],
      kn: "ಬ್ಯಾಂಕ್ / ಕಾರ್ಡ್ ವಿವರ ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್ ಕೇಳುತ್ತದೆ.", ta: "வங்கி / கார்டு விவரங்கள் அல்லது கடவுச்சொல் கேட்கிறது." },
    remote_app: { re: [/(ಆ್ಯಪ್|ಆಪ್).{0,20}(ಡೌನ್‌?ಲೋಡ್|ಇನ್‌?ಸ್ಟಾಲ್)/, /(ஆப்|செயலி).{0,20}(டவுன்லோட்|பதிவிறக்க|இன்ஸ்டால்)/],
      kn: "ಆ್ಯಪ್ / APK ಅಥವಾ ಸ್ಕ್ರೀನ್-ಶೇರಿಂಗ್ ಟೂಲ್ ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಲು ಹೇಳುತ್ತದೆ — ಇದರಿಂದ ವಂಚಕರು ನಿಮ್ಮ ಫೋನ್ ಸಂಪೂರ್ಣ ನಿಯಂತ್ರಿಸಬಹುದು.",
      ta: "ஆப் / APK அல்லது திரை பகிர்வு கருவியை நிறுவச் சொல்கிறது — இதனால் மோசடியாளர்கள் உங்கள் போனை முழுமையாகக் கட்டுப்படுத்தலாம்." },
    call_number: { re: [/(ಕರೆ\s*ಮಾಡಿ|ಸಂಪರ್ಕಿಸಿ).{0,25}\d{10}|\d{10}.{0,15}(ಕರೆ\s*ಮಾಡಿ|ಸಂಪರ್ಕಿಸಿ)/, /(அழைக்கவும்|அழையுங்கள்|தொடர்பு\s*கொள்ள).{0,25}\d{10}|\d{10}.{0,20}(அழைக்கவும்|அழையுங்கள்|தொடர்பு\s*கொள்ள)/],
      kn: "ಖಾಸಗಿ ಮೊಬೈಲ್ ನಂಬರ್‌ಗೆ ಕರೆ ಮಾಡಲು ಹೇಳುತ್ತದೆ. ಅಧಿಕೃತ ಸಹಾಯವಾಣಿಗಳು ಅಧಿಕೃತ ವೆಬ್‌ಸೈಟ್‌ನಲ್ಲಿರುತ್ತವೆ, ಯಾವುದೋ SMS ನಲ್ಲಲ್ಲ.",
      ta: "தனிப்பட்ட மொபைல் எண்ணை அழைக்கச் சொல்கிறது. அதிகாரப்பூர்வ உதவி எண்கள் அதிகாரப்பூர்வ இணையதளத்தில் இருக்கும், ஏதோ SMS-இல் அல்ல." },
    advance_fee: { re: [/(ಶುಲ್ಕ|ಫೀಸ್).{0,15}(ಪಾವತಿಸಿ|ಕಟ್ಟಿ|ಕಳುಹಿಸಿ)/, /(கட்டணம்|ஃபீஸ்).{0,15}(செலுத்தவும்|செலுத்துங்க|கட்டுங்க|அனுப்பவும்)/],
      kn: "ದೊಡ್ಡ ಲಾಭಕ್ಕಾಗಿ ಮೊದಲು ಸಣ್ಣ 'ಶುಲ್ಕ' ಕೇಳುತ್ತದೆ — ಹಳೆಯ ವಂಚನೆ ತಂತ್ರ.", ta: "பெரிய பலனுக்கு முதலில் சிறிய 'கட்டணம்' கேட்கிறது — பழைய மோசடி தந்திரம்." },
    urgency: { re: [/ತಕ್ಷಣ|ಈಗಲೇ|ಇಂದೇ|ಕೊನೆಯ\s*ಎಚ್ಚರಿಕೆ/, /உடனடியாக|உடனே|இன்றே|கடைசி\s*எச்சரிக்கை/],
      kn: "ಭಯ ಮತ್ತು ಕಡಿಮೆ ಸಮಯದ ಒತ್ತಡ ಸೃಷ್ಟಿಸುತ್ತದೆ — ಯೋಚಿಸುವ ಮೊದಲೇ ನೀವು ಕ್ರಮ ಕೈಗೊಳ್ಳಲಿ ಎಂದು.", ta: "பயமும் குறைந்த நேர அழுத்தமும் உருவாக்குகிறது — நீங்கள் யோசிக்காமல் செயல்பட." },
    fastag_challan: { re: [/ಫಾಸ್ಟ್ಯಾಗ್.{0,40}(ನಿಷ್ಕ್ರಿಯ|ದಂಡ|ಜುಲ್ಮಾನೆ|ಬ್ಲಾಕ್)/, /(ஃபாஸ்டேக்|சாலன்|சுங்கம்).{0,40}(அபராதம்|செலுத்த|முடக்கு)/],
      kn: "FASTag, ಟೋಲ್ ಅಥವಾ ಚಲಾನ್ ದಂಡದ ಬೆದರಿಕೆ ಮತ್ತು ಪಾವತಿ ಬೇಡಿಕೆ. ನಿಜವಾದ ಇಲಾಖೆ ಯಾದೃಚ್ಛಿಕ SMS ಲಿಂಕ್ ಮೂಲಕ ದಂಡ ವಸೂಲಿ ಮಾಡುವುದಿಲ್ಲ.",
      ta: "FASTag, டோல் அல்லது சாலன் அபராத மிரட்டலும் பணம் கேட்பதும். உண்மையான துறை சீரற்ற SMS இணைப்பில் அபராதம் வசூலிக்காது." },
    investment_guarantee: { re: [/ಖಚಿತ.{0,30}(\d+\s*%|ಲಾಭ|ರಿಟರ್ನ್)/, /உத்தரவாத.{0,30}(\d+\s*%|லாபம்|வருமானம்)/],
      kn: "ಖಚಿತ ಅಥವಾ ದ್ವಿಗುಣ ಲಾಭದ ಭರವಸೆ. ನಿಜವಾದ ಬ್ಯಾಂಕ್‌ಗಳು ಮತ್ತು SEBI ನೋಂದಾಯಿತ ಸಂಸ್ಥೆಗಳು ಖಚಿತ ಲಾಭವನ್ನು ಭರವಸೆ ನೀಡುವುದಿಲ್ಲ.",
      ta: "உத்தரவாத அல்லது இரட்டிப்பு லாப வாக்குறுதி. உண்மையான வங்கிகளும் SEBI பதிவு நிறுவனங்களும் உறுதி லாபம் சொல்வதில்லை." },
  };
  for (const r of RULES) { const l = LOCAL[r.id]; if (l) { r.re.push(...l.re); r.kn = l.kn; r.ta = l.ta; } }

  // ---- Link analysis --------------------------------------------------------
  const SHORTENERS = ["bit.ly", "tinyurl.com", "cutt.ly", "is.gd", "t.ly", "rb.gy", "shorturl.at", "tiny.cc", "goo.gl", "ow.ly", "s.id", "rebrand.ly", "t.co", "bitly.ws", "shrtco.de", "v.gd", "u.to", "clck.ru", "qr.ae"];
  const RISKY_TLDS = ["xyz", "top", "click", "live", "icu", "shop", "buzz", "rest", "cyou", "vip", "info", "online", "site", "fun", "monster", "sbs", "cfd", "lol", "win", "loan", "work", "support", "apk"];
  const OFFICIAL = {
    sbi: ["sbi.co.in", "onlinesbi.sbi", "sbi.bank.in", "yonosbi.sbi"], hdfc: ["hdfcbank.com", "hdfc.bank.in"], icici: ["icicibank.com", "icici.bank.in"],
    axis: ["axisbank.com", "axis.bank.in"], kotak: ["kotak.com"], paytm: ["paytm.com"], phonepe: ["phonepe.com"], gpay: ["pay.google.com"],
    amazon: ["amazon.in", "amazon.com"], flipkart: ["flipkart.com"], indiapost: ["indiapost.gov.in"], uidai: ["uidai.gov.in"],
    incometax: ["incometax.gov.in"], npci: ["npci.org.in"], airtel: ["airtel.in"], jio: ["jio.com"], bescom: ["bescom.co.in", "bescom.karnataka.gov.in"],
    epfo: ["epfindia.gov.in"], irctc: ["irctc.co.in"], fedex: ["fedex.com"], dhl: ["dhl.com"], bluedart: ["bluedart.com"],
    ihmcl: ["ihmcl.com"],
  };
  const MULTI_TLD = new Set(["co.in", "com.in", "net.in", "org.in", "gen.in", "firm.in", "ac.in", "edu.in", "res.in", "gov.in", "nic.in", "bank.in", "ernet.in"]);
  const BRAND_GLUE = /^(online|secure|login|verify|update|kyc|bank|pay|app|india|net|portal|support|my|the|new|e|www|account|auth|in|upi)?$/;
  const URL_RE = /\b((?:https?:\/\/|www\.)[^\s<>"']+|(?:[a-z0-9-]+\.)+(?:[a-z]{2,24})(?:\/[^\s<>"']*)?)/gi;

  function hostOf(u) {
    let s = u.replace(/^[("'[]+/, "").replace(/[)"'.,!?\]]+$/, "");
    if (!/^https?:\/\//i.test(s)) s = "http://" + s;
    try { return { url: s, host: new URL(s).hostname.toLowerCase(), https: /^https:/i.test(u) }; } catch { return null; }
  }
  const endsWithDomain = (host, d) => host === d || host.endsWith("." + d);
  function registrableDomain(host) {
    const parts = String(host || "").split(".");
    if (parts.length < 2) return host;
    const last2 = parts.slice(-2).join(".");
    if (MULTI_TLD.has(last2) && parts.length >= 3) return parts.slice(-3).join(".");
    return last2;
  }
  function brandInLabel(label, brand) {
    if (!label || !brand || brand.length < 3) return false;
    for (const p of label.split("-")) {
      if (!p) continue;
      if (p === brand) return true;
      if (p.length > brand.length && p.endsWith(brand) && BRAND_GLUE.test(p.slice(0, -brand.length))) return true;
      if (p.length > brand.length && p.startsWith(brand) && BRAND_GLUE.test(p.slice(brand.length))) return true;
    }
    return false;
  }

  function analyzeLinks(text) {
    URL_RE.lastIndex = 0;
    const found = [];
    const seen = new Set();
    for (const m of text.matchAll(URL_RE)) {
      const raw = m[0];
      if (/^\d+(\.\d+)*$/.test(raw) || /@/.test(text.slice(Math.max(0, m.index - 1), m.index)) || text[m.index + raw.length] === "@") continue; // skip numbers / emails / UPI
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
      const root = registrableDomain(h.host);
      let spoofBrand = null;
      if (!official) {
        const sub = h.host === root ? "" : h.host.slice(0, Math.max(0, h.host.length - root.length - 1));
        if (sub) spoofBrand = Object.keys(OFFICIAL).find((b) => sub.split(".").some((label) => brandInLabel(label, b))) || null;
        if (spoofBrand) flags.push("spoof:" + spoofBrand);
        else {
          const flat = h.host.replace(/[-.]/g, "");
          const brand = Object.keys(OFFICIAL).find((b) => b.length >= 3 && flat.includes(b));
          if (brand) flags.push("lookalike:" + brand);
        }
      }
      if (/\.apk(\b|$)/i.test(h.url)) flags.push("apk");
      if (!official && (h.host.match(/-/g) || []).length >= 2) flags.push("many_hyphens");
      found.push({ text: raw, index: m.index, host: h.host, official, flags, root, spoofBrand });
    }
    return found;
  }

  const LINK_SIGNALS = {
    shortener: { w: 20, en: "Uses a short link that hides the real website.", hi: "छोटा लिंक इस्तेमाल करता है जो असली वेबसाइट छिपाता है।", kn: "ಹಿಂದಿನ ನಿಜವಾದ ವೆಬ್‌ಸೈಟ್ ಮರೆಮಾಡುವ ಶಾರ್ಟ್ ಲಿಂಕ್.", ta: "உண்மையான இணையதளத்தை மறைக்கும் சுருக்கு இணைப்பு." },
    ip: { w: 30, en: "Link is a raw IP address, not a real website name.", hi: "लिंक वेबसाइट नाम नहीं, सीधा IP पता है।", kn: "ಲಿಂಕ್ ವೆಬ್‌ಸೈಟ್ ಹೆಸರಲ್ಲ, ನೇರ IP ವಿಳಾಸ.", ta: "இணைப்பு இணையதளப் பெயர் அல்ல, நேரடி IP முகவரி." },
    punycode: { w: 30, en: "Link uses look-alike characters to imitate a real site.", hi: "लिंक असली साइट जैसे दिखने वाले अक्षरों का उपयोग करता है।", kn: "ನಿಜವಾದ ಸೈಟ್‌ನಂತೆ ಕಾಣುವ ಅಕ್ಷರಗಳನ್ನು ಬಳಸುತ್ತದೆ.", ta: "உண்மையான தளம் போல் தோன்றும் எழுத்துகளைப் பயன்படுத்துகிறது." },
    risky_tld: { w: 20, en: "Website ending (.xyz, .top, .click…) is commonly used by scam sites.", hi: "वेबसाइट का अंत (.xyz, .top, .click…) अक्सर ठगी साइटों में होता है।", kn: "(.xyz, .top, .click…) ಎಂದು ಕೊನೆಗೊಳ್ಳುವ ವೆಬ್‌ಸೈಟ್‌ಗಳು ಹೆಚ್ಚಾಗಿ ವಂಚನೆ ಸೈಟ್‌ಗಳು.", ta: "(.xyz, .top, .click…) என முடியும் இணையதளங்கள் பெரும்பாலும் மோசடி தளங்கள்." },
    lookalike: { w: 35, en: "Fake look-alike of a real brand's website", hi: "असली ब्रांड की वेबसाइट की नकल", kn: "ನಿಜವಾದ ಬ್ರ್ಯಾಂಡ್ ವೆಬ್‌ಸೈಟ್‌ನ ನಕಲು", ta: "உண்மையான பிராண்ட் இணையதளத்தின் போலி" },
    spoof: { w: 70, en: "A bank or UPI brand is only in the subdomain of an unrelated website", hi: "बैंक या UPI ब्रांड सिर्फ़ किसी और वेबसाइट के सबडोमेन में है", kn: "ಬ್ಯಾಂಕ್ ಅಥವಾ UPI ಬ್ರ್ಯಾಂಡ್ ಬೇರೆ ವೆಬ್‌ಸೈಟ್‌ನ ಸಬ್‌ಡೊಮೇನ್‌ನಲ್ಲಿದೆ", ta: "வங்கி அல்லது UPI பிராண்ட் வேறு இணையதளத்தின் துணை முகவரியில் மட்டும் உள்ளது" },
    apk: { w: 45, en: "Link downloads an Android app (.apk) from outside the Play Store.", hi: "लिंक Play Store के बाहर से Android ऐप (.apk) डाउनलोड करता है।", kn: "ಲಿಂಕ್ Play Store ಹೊರಗಿನಿಂದ Android ಆ್ಯಪ್ (.apk) ಡೌನ್‌ಲೋಡ್ ಮಾಡುತ್ತದೆ.", ta: "இணைப்பு Play Store-க்கு வெளியே Android ஆப் (.apk) பதிவிறக்குகிறது." },
    many_hyphens: { w: 10, en: "Odd website name with many hyphens.", hi: "कई हाइफ़न वाला अजीब वेबसाइट नाम।", kn: "ಹಲವು ಹೈಫನ್‌ಗಳಿರುವ ವಿಚಿತ್ರ ವೆಬ್‌ಸೈಟ್ ಹೆಸರು.", ta: "பல ஹைஃபன்கள் கொண்ட வித்தியாசமான இணையதளப் பெயர்." },
  };

  const UPI_ID_RE = /\b[a-z0-9._-]{2,}@(?:ok)?(?:ybl|upi|paytm|ibl|axl|sbi|icici|hdfcbank|apl|kotak|axisbank|oksbi|okaxis|okhdfcbank|okicici|freecharge|airtel|jio|waicici|yesbank|pthdfc|ptsbi|ptyes|ptaxis)\b/i;

  // ---- De-obfuscation (spaced letters, leetspeak, zero-width, hxxp) ----
  const ZW_RE = /[\u200B-\u200D\uFEFF\u2060\u00AD\u180E]/;
  const LEET_MAP = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s" };
  const LEET_TARGETS = new Set(["blocked", "block", "expired", "expire", "expires", "expiring", "suspended", "suspend", "account", "update", "updated", "verify", "verified", "verification", "urgent", "immediately", "kyc", "otp", "bank", "password", "penalty", "fastag", "recharge", "deactivated", "deactivate", "limited", "winner", "lottery", "prize", "login", "secure"]);
  function deobfuscate(raw) {
    const tricks = [];
    let norm = "";
    const map = [];
    const push = (ch, orig) => { map.push(orig); norm += ch; };
    const isAlnum = (c) => /[A-Za-z0-9]/.test(c || "");
    let i = 0, zwCount = 0, zwFirst = -1;
    while (i < raw.length) {
      const ch = raw[i];
      if (ZW_RE.test(ch)) { if (zwFirst < 0) zwFirst = i; zwCount++; i++; continue; }
      if (ch === "\u2019" || ch === "\u2018" || ch === "\u02BC") { push("'", i); i++; continue; }
      if (/k/i.test(ch) && (i === 0 || !isAlnum(raw[i - 1]))) {
        const dotted = /^k[.\-_]y[.\-_]c(?![A-Za-z0-9])/i.exec(raw.slice(i));
        if (dotted) {
          const original = dotted[0];
          const letters = [];
          for (let k = 0; k < original.length; k++) if (/[a-z]/i.test(original[k])) letters.push(i + k);
          tricks.push({ kind: "spaced", original, decoded: "kyc", index: i });
          push("k", letters[0]); push("y", letters[1]); push("c", letters[2]);
          i += original.length;
          continue;
        }
      }
      if (isAlnum(ch) && (i === 0 || !isAlnum(raw[i - 1]))) {
        const chars = [], idxs = [];
        let j = i;
        while (j < raw.length && isAlnum(raw[j]) && !(j + 1 < raw.length && isAlnum(raw[j + 1]))) {
          chars.push(raw[j]); idxs.push(j);
          const gap = raw[j + 1];
          if (gap === " " || gap === "\t" || gap === "\u00A0") {
            const n = j + 2;
            if (n < raw.length && isAlnum(raw[n]) && !(n + 1 < raw.length && isAlnum(raw[n + 1]))) { j = n; continue; }
          }
          break;
        }
        if (chars.length >= 3) {
          const end = idxs[idxs.length - 1] + 1;
          tricks.push({ kind: "spaced", original: raw.slice(i, end), decoded: chars.join(""), index: i });
          for (let k = 0; k < chars.length; k++) push(chars[k], idxs[k]);
          i = end;
          continue;
        }
      }
      if (/[A-Za-z]/.test(ch) && (i === 0 || !/[A-Za-z0-9]/.test(raw[i - 1]))) {
        let j = i, word = "";
        const idxs = [];
        while (j < raw.length && /[A-Za-z0-9@$]/.test(raw[j])) { word += raw[j]; idxs.push(j); j++; }
        if (word.length >= 4 && /[a-z]/i.test(word) && /[0-9@$]/.test(word)) {
          const decoded = word.replace(/[013457@$]/g, (c) => LEET_MAP[c] || c);
          const digits = (word.match(/\d/g) || []).length;
          if (digits < word.length - 1 && decoded.toLowerCase() !== word.toLowerCase() && LEET_TARGETS.has(decoded.toLowerCase())) {
            tricks.push({ kind: "leet", original: word, decoded, index: i });
            for (let k = 0; k < decoded.length; k++) push(decoded[k], idxs[k]);
            i = j;
            continue;
          }
        }
      }
      push(ch, i);
      i++;
    }
    if (zwCount) tricks.push({ kind: "zero-width", original: "zero-width ×" + zwCount, decoded: "removed", index: zwFirst });
    if (/hxxps?/i.test(norm)) {
      const re = /hxxps|hxxp/gi;
      let m;
      while ((m = re.exec(norm))) {
        const a = map[m.index], b = map[m.index + m[0].length - 1] + 1;
        tricks.push({ kind: "hxxp", original: raw.slice(a, b), decoded: /s$/i.test(m[0]) ? "https" : "http", index: a });
      }
      norm = norm.replace(/hxxps/gi, (s) => (s[0] === "H" ? "H" : "h") + "ttps").replace(/hxxp/gi, (s) => (s[0] === "H" ? "H" : "h") + "ttp");
    }
    return { text: norm, map, tricks };
  }
  function rawSpan(map, raw, start, end) {
    if (!map.length || start < 0 || start >= map.length || end <= start) return null;
    const a = map[start];
    const last = map[Math.min(map.length, end) - 1];
    if (last == null || last < a) return null;
    return { start: a, end: last + 1, text: raw.slice(a, last + 1) };
  }
  function blankUrls(text) {
    return text.replace(/\b((?:https?:\/\/|www\.)[^\s<>"']+|(?:[a-z0-9-]+\.)+(?:[a-z]{2,24})(?:\/[^\s<>"']*)?)/gi, (m) => " ".repeat(m.length));
  }
  function otpNegated(text, index, len) {
    const before = text.slice(Math.max(0, index - 30), index);
    if (/(do\s*not|don'?t|never|not\s*to|mat|na\s*karein|na\s*kare|कभी\s*न|न\s*करें|मत)\s*\S*\s*$/i.test(before)) return true;
    return /\b(do\s*not|don'?t|never)\s+(share|send|tell|forward|give|read|batao)\b/i.test(text.slice(index, index + len));
  }
  function scoreOf(list) {
    const sorted = [...list].sort((a, b) => b.weight - a.weight);
    let score = 0;
    sorted.forEach((s, i) => { score += i === 0 ? s.weight : s.weight * 0.7; });
    if (sorted.length >= 3) score += 10;
    return { sorted, score: Math.min(100, Math.round(score)) };
  }
  function pickType(list, verdict) {
    if (verdict === "safe" || !list.length) return null;
    const types = new Set(list.map((s) => s.type).filter(Boolean));
    const ids = new Set(list.map((s) => s.id));
    const hasOtp = ids.has("otp_ask") || types.has("otp");
    // KYC (and other full scripts) stay themselves when they also ask for an OTP.
    // A bare OTP / code ask must not be labelled refund or lottery.
    if (types.has("digital_arrest")) return "digital_arrest";
    if (types.has("family")) return "family";
    if (types.has("fastag")) return "fastag";
    if (types.has("kyc")) return "kyc";
    if (hasOtp) return "otp";
    if (types.has("electricity")) return "electricity";
    if (types.has("parcel")) return "parcel";
    if (types.has("job")) return "job";
    if (types.has("investment")) return "investment";
    if (types.has("loan")) return "loan";
    if (types.has("lottery")) return "lottery";
    if (types.has("upi")) return "upi";
    if (types.has("refund")) return "refund";
    if (types.has("apk")) return "apk";
    if (list.some((s) => String(s.id).startsWith("link_"))) return "phishing_link";
    return "other";
  }

  // ---- Main -----------------------------------------------------------------
  function analyze(input) {
    const raw = String(input || "").slice(0, 4000);
    const de = deobfuscate(raw);
    const text = de.text;
    const signals = [];
    const addRaw = (id, type, weight, en, hi, match, start, kn, ta) => signals.push({ id, type, weight, en, hi, kn: kn || en, ta: ta || en, match: match ? String(match).slice(0, 80) : null,
      span: match && start >= 0 ? [start, start + String(match).length] : null });
    const addNorm = (id, type, weight, en, hi, normMatch, normStart, kn, ta) => {
      const sp = rawSpan(de.map, raw, normStart, normStart + String(normMatch || "").length);
      if (!sp) return;
      addRaw(id, type, weight, en, hi, sp.text, sp.start, kn, ta);
    };

    const rulesText = blankUrls(text);
    for (const r of RULES) {
      for (const re of r.re) {
        const m = rulesText.match(re);
        if (!m) continue;
        if (r.id === "otp_ask" ? otpNegated(text, m.index, m[0].length) : (r.negate && r.negate.test(text.slice(Math.max(0, m.index - 30), m.index)))) continue;
        addNorm(r.id, r.type, r.weight, r.en, r.hi, m[0], m.index, r.kn, r.ta);
        break;
      }
    }

    const links = analyzeLinks(text).map((l) => {
      const sp = rawSpan(de.map, raw, l.index, l.index + String(l.text).length);
      return sp ? { ...l, text: sp.text, index: sp.start } : l;
    });
    const linkFlagsSeen = new Set();
    for (const l of links) {
      for (const f of l.flags) {
        const [k, brand] = f.split(":");
        if (linkFlagsSeen.has(k)) continue;
        linkFlagsSeen.add(k);
        const s = LINK_SIGNALS[k];
        if (!s) continue;
        let sfx = "";
        if (k === "spoof") sfx = " — " + (brand || "").toUpperCase() + " is only in the subdomain; the real site is " + (l.root || l.host);
        else if (brand) sfx = " (" + brand.toUpperCase() + "): " + l.host;
        addRaw("link_" + k, k === "apk" ? "apk" : null, s.w, s.en + sfx, s.hi + sfx, l.text, l.index, s.kn + sfx, s.ta + sfx);
      }
    }
    const unknownLinks = links.filter((l) => !l.official);
    if (unknownLinks.length && signals.length && !linkFlagsSeen.size) {
      addRaw("link_unknown", null, 10, "Contains a link to an unknown website together with other warning signs.", "अन्य चेतावनी संकेतों के साथ अनजान वेबसाइट का लिंक।", unknownLinks[0].text, unknownLinks[0].index, "ಇತರ ಎಚ್ಚರಿಕೆ ಸಂಕೇತಗಳ ಜೊತೆಗೆ ಅಪರಿಚಿತ ವೆಬ್‌ಸೈಟ್ ಲಿಂಕ್.", "பிற எச்சரிக்கை அறிகுறிகளுடன் அறியப்படாத இணையதள இணைப்பு.");
    }

    const upi = text.match(UPI_ID_RE);
    if (upi && /(pay|send|transfer|fee|charge|deposit|refund|bhej|भेज|शुल्क|ಪಾವತಿ|ಕಳುಹಿಸಿ|ಶುಲ್ಕ|செலுத்த|அனுப்ப|கட்டணம்)/i.test(text)) {
      const sp = rawSpan(de.map, raw, upi.index, upi.index + upi[0].length);
      if (sp) addRaw("upi_id_pay", "upi", 20, "Asks you to pay a personal UPI ID (" + upi[0] + "). Government offices and companies don't collect fees this way.", "निजी UPI ID (" + upi[0] + ") पर भुगतान माँगता है। सरकारी दफ़्तर/कंपनियाँ ऐसे फीस नहीं लेतीं।", sp.text, sp.start,
        "ಖಾಸಗಿ UPI ID (" + upi[0] + ") ಗೆ ಪಾವತಿಸಲು ಹೇಳುತ್ತದೆ. ಸರ್ಕಾರಿ ಕಚೇರಿ/ಕಂಪನಿಗಳು ಹೀಗೆ ಶುಲ್ಕ ಪಡೆಯುವುದಿಲ್ಲ.", "தனிப்பட்ட UPI ID (" + upi[0] + ") க்கு பணம் செலுத்தச் சொல்கிறது. அரசு அலுவலகங்கள்/நிறுவனங்கள் இப்படி கட்டணம் வாங்காது.");
    }

    const idsNow = () => new Set(signals.map((s) => s.id));
    if (idsNow().has("lottery_prize") && (idsNow().has("advance_fee") || idsNow().has("upi_id_pay") || /processing\s*fee|pay.{0,20}(fee|to\s*claim)/i.test(text))) {
      const m = text.match(/processing\s*fee|kbc|lottery|prize|lucky\s*draw/i);
      if (m) addNorm("lottery_fee", null, 36, "A prize or KBC message also asks for a fee or payment. Real prizes never charge you to claim them.", "इनाम या KBC संदेश फीस या भुगतान भी माँगता है। असली इनाम क्लेम करने के लिए पैसे नहीं माँगता।", m[0], m.index,
        "ಬಹುಮಾನ ಅಥವಾ KBC ಸಂದೇಶ ಶುಲ್ಕವನ್ನೂ ಕೇಳುತ್ತದೆ. ನಿಜವಾದ ಬಹುಮಾನಕ್ಕೆ ಹಣ ಬೇಕಿಲ್ಲ.", "பரிசு அல்லது KBC செய்தி கட்டணமும் கேட்கிறது. உண்மையான பரிசுக்கு பணம் தேவையில்லை.");
    }
    const kin = /\b(papa|mom|mummy|mumma|maa|amma|dad|daddy|dadi|dada|beta|beti|bhai|didi)\b/i.test(text);
    const fresh = /new\s*(mobile\s*)?(number|no\.?|phone|sim)|changed\s*(my\s*)?number|नया\s*नंबर|ಹೊಸ\s*ನಂಬರ್|புதிய\s*எண்/i.test(text);
    const hush = /(don'?t|do\s*not|dont|never)\s+(call|phone|dial|contact|tell)|call\s+mat|phone\s+mat|mat\s+(call|batana)|kisi\s*ko\s*mat/i.test(text);
    const money = /(send|transfer|pay|deposit|bhej).{0,40}(₹|rs\.?|inr|rupee|upi\b|\d[\d,]{3,})/i.test(text);
    const directed = kin || /@/.test(text) || /please|kindly|urgent/i.test(text);
    if (fresh && hush && money && directed && !/\b(i'?ll|i will|we will)\s+send\b/i.test(text)) {
      const m = text.match(/new\s*(mobile\s*)?(number|no\.?|phone|sim)|don'?t\s+call|do\s*not\s+call/i);
      if (m) addNorm("family_impersonation", "family", 78, "New number, a request not to call, and an urgent money or UPI demand. This is the family-impersonation script. Call their old number first.", "नया नंबर, कॉल न करने को कहना, और तुरंत पैसे या UPI की माँग। यह परिवार बनकर ठगी है। पहले उनके पुराने नंबर पर कॉल करें।", m[0], m.index,
        "ಹೊಸ ನಂಬರ್, ಕರೆ ಮಾಡಬೇಡ ಎಂಬುದು ಮತ್ತು ತುರ್ತು ಹಣ/UPI ಬೇಡಿಕೆ. ಇದು ಕುಟುಂಬದ ವೇಷ. ಮೊದಲು ಹಳೆಯ ನಂಬರ್‌ಗೆ ಕರೆ ಮಾಡಿ.", "புதிய எண், அழைக்க வேண்டாம் என்பதும் அவசர பணம்/UPI கோரிக்கையும். இது குடும்ப ஆள்மாறாட்டம். முதலில் பழைய எண்ணில் அழையுங்கள்.");
    }
    if (de.tricks.length && signals.length && !idsNow().has("obfuscation")) {
      const tr = de.tricks.find((t) => t.kind !== "zero-width" && t.original && raw.indexOf(t.original) >= 0) || de.tricks[0];
      const hidden = tr.kind === "zero-width";
      const matchText = hidden ? raw.slice(tr.index, tr.index + 1) : tr.original;
      const start = hidden ? tr.index : raw.indexOf(tr.original);
      if (matchText && start >= 0) addRaw("obfuscation", null, 38,
        "Disguised text (" + (hidden ? "hidden characters" : tr.original + " → " + tr.decoded) + "). Spacing, digit swaps or invisible characters are there so the scam is harder to spot.",
        "छिपाया हुआ टेक्स्ट (" + (hidden ? "अदृश्य अक्षर" : tr.original + " → " + tr.decoded) + ")। स्पेस, अंक या अदृश्य अक्षर ठगी को छिपाने के लिए हैं।",
        matchText, start,
        "ಮರೆಮಾಡಿದ ಪಠ್ಯ (" + (hidden ? "ಅದೃಶ್ಯ ಅಕ್ಷರ" : tr.original + " → " + tr.decoded) + ").",
        "மறைக்கப்பட்ட உரை (" + (hidden ? "மறைந்த எழுத்து" : tr.original + " → " + tr.decoded) + ").");
    }

    let packed = scoreOf(signals);
    let secondPass = { ran: false, source: null, intents: [], bedrock: false };
    if (packed.score >= 20 && packed.score <= 60) {
      const ctx = contextualSecondPass(raw, signals, links);
      secondPass = { ran: true, source: "local", intents: ctx.intents, bedrock: false };
      if (ctx.extra.length) { signals.push(...ctx.extra); packed = scoreOf(signals); }
    }
    let score = packed.score;
    if (signals.length && score < 25) score = 25;
    let verdict = score >= 60 ? "scam" : score >= 25 ? "suspicious" : "safe";
    if (signals.length && verdict === "safe") { verdict = "suspicious"; score = Math.max(score, 25); }
    const scamType = pickType(signals, verdict);
    const grayZone = !!(secondPass.ran && score >= 20 && score <= 60 && verdict !== "scam");
    const officialOnly = links.length > 0 && links.every((l) => l.official);
    const domains = links.filter((l) => (l.flags || []).some((f) => f.startsWith("spoof:"))).map((l) => ({
      host: l.host, root: l.root, brand: l.spoofBrand, subdomain: l.host.endsWith("." + l.root) ? l.host.slice(0, -(l.root.length + 1)) : "",
    }));
    return {
      verdict, score, scamType, signals: packed.sorted,
      links: links.map((l) => ({ host: l.host, official: l.official, flags: l.flags, root: l.root || null, spoofBrand: l.spoofBrand || null, url: l.text })),
      officialLinksOnly: officialOnly,
      advice: adviceFor(verdict, scamType, signals),
      anatomy: { decodedText: de.text !== raw ? de.text : null, tricks: de.tricks.map(({ kind, original, decoded }) => ({ kind, original, decoded })), domains },
      secondPass, grayZone,
      engine: "rules-v2",
    };
  }

  function contextualSecondPass(raw, signals, links) {
    const ids = new Set(signals.map((s) => s.id));
    const intents = [];
    const payment = ids.has("upi_id_pay") || ids.has("upi_collect") || ids.has("advance_fee") || /(send|pay|transfer).{0,40}(₹|rs\.?|inr|\bupi\b|rupee)/i.test(raw);
    const credential = ids.has("otp_ask") || ids.has("personal_info");
    const pressure = ids.has("urgency") || ids.has("kyc_block") || ids.has("digital_arrest") || ids.has("fastag_challan") || ids.has("electricity");
    const lure = ids.has("lottery_prize") || ids.has("job_task") || ids.has("investment") || ids.has("investment_guarantee");
    const riskyLink = links.some((l) => !l.official && l.flags && l.flags.length);
    if (payment) intents.push("payment");
    if (credential) intents.push("credential");
    if (pressure) intents.push("pressure");
    if (lure) intents.push("lure");
    if (riskyLink) intents.push("link");
    const extra = [];
    const push = (id, weight, en, hi, kn, ta, re) => {
      if (ids.has(id)) return;
      const m = raw.match(re);
      const match = m ? m[0] : raw.slice(0, Math.min(40, raw.length));
      const start = m ? m.index : 0;
      extra.push({ id, type: null, weight, en, hi, kn, ta, match: String(match).slice(0, 80), span: [start, start + String(match).length] });
    };
    if (riskyLink && payment) push("context_link_pay", 42,
      "A payment request is paired with a link that hides or fakes the real website.",
      "भुगतान की माँग ऐसे लिंक के साथ है जो असली वेबसाइट छिपाता या नकल करता है।",
      "ಪಾವತಿ ಬೇಡಿಕೆ ನಿಜವಾದ ಸೈಟ್ ಮರೆಮಾಡುವ ಅಥವಾ ನಕಲು ಲಿಂಕ್ ಜೊತೆಗಿದೆ.",
      "பணக் கோரிக்கை உண்மையான தளத்தை மறைக்கும் அல்லது போலி இணைப்புடன் உள்ளது.",
      /bit\.ly|tinyurl|pay|fee|http|upi|₹|\brs\b/i);
    if (lure && payment && !ids.has("lottery_fee")) push("context_lure_pay", 36,
      "A prize, job or profit offer also asks for a payment.",
      "इनाम, नौकरी या मुनाफे के ऑफर के साथ भुगतान भी माँगा गया है।",
      "ಬಹುಮಾನ, ಕೆಲಸ ಅಥವಾ ಲಾಭದ ಆಫರ್ ಜೊತೆಗೆ ಪಾವತಿಯನ್ನೂ ಕೇಳುತ್ತದೆ.",
      "பரிசு, வேலை அல்லது லாப சலுகையுடன் பணமும் கேட்கிறது.",
      /fee|pay|lottery|kbc|return|job|task/i);
    return { extra, intents };
  }

  const ADVICE_LOCAL = [["No common scam signs found.", "ಸಾಮಾನ್ಯ ವಂಚನೆ ಸಂಕೇತಗಳು ಕಂಡುಬಂದಿಲ್ಲ. ಆದರೂ OTP / PIN ಯಾರಿಗೂ ಹೇಳಬೇಡಿ, ಲಿಂಕ್ ಬದಲು ನೇರವಾಗಿ ಬ್ಯಾಂಕ್ ಆ್ಯಪ್ ತೆರೆಯಿರಿ.", "பொதுவான மோசடி அறிகுறிகள் இல்லை. இருந்தாலும் OTP / PIN யாரிடமும் சொல்லாதீர்கள், இணைப்புக்குப் பதில் வங்கி ஆப்பை நேரடியாகத் திறங்கள்."], ["Do NOT click the link", "ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ, ನಂಬರ್‌ಗೆ ಕರೆ ಮಾಡಬೇಡಿ, ಉತ್ತರಿಸಬೇಡಿ.", "இணைப்பைக் கிளிக் செய்யாதீர்கள், எண்ணை அழைக்காதீர்கள், பதில் அனுப்பாதீர்கள்."], ["Never share OTP, UPI PIN, CVV or passwords", "OTP, UPI PIN, CVV ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್ ಯಾರಿಗೂ ಹೇಳಬೇಡಿ.", "OTP, UPI PIN, CVV அல்லது கடவுச்சொல்லை யாரிடமும் சொல்லாதீர்கள்."], ["Hang up. Police/CBI never do", "ಕರೆ ಕಡಿತಗೊಳಿಸಿ. ಪೊಲೀಸ್/CBI ವೀಡಿಯೊ ಕರೆಯಲ್ಲಿ 'ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್' ಮಾಡುವುದಿಲ್ಲ. ಕುಟುಂಬದವರೊಂದಿಗೆ ಮಾತನಾಡಿ, ನಂತರ 1930 ಗೆ ಕರೆ ಮಾಡಿ.", "அழைப்பைத் துண்டியுங்கள். காவல்துறை/CBI வீடியோ அழைப்பில் 'டிஜிட்டல் கைது' செய்யாது. குடும்பத்தினரிடம் பேசுங்கள், பிறகு 1930 அழையுங்கள்."], ["Check directly: open your bank", "ನೇರವಾಗಿ ಪರಿಶೀಲಿಸಿ: ಬ್ಯಾಂಕ್ / ವಿದ್ಯುತ್ ಮಂಡಳಿಯ ಅಧಿಕೃತ ಆ್ಯಪ್ ಅಥವಾ ವೆಬ್‌ಸೈಟ್ ತೆರೆಯಿರಿ, ಅಥವಾ ಶಾಖೆಗೆ ಭೇಟಿ ನೀಡಿ.", "நேரடியாகச் சரிபாருங்கள்: வங்கி / மின் வாரியத்தின் அதிகாரப்பூர்வ ஆப் அல்லது இணையதளத்தைத் திறங்கள், அல்லது கிளைக்குச் செல்லுங்கள்."], ["Decline any UPI collect request", "ನೀವು ಆರಂಭಿಸದ UPI ಕಲೆಕ್ಟ್ ರಿಕ್ವೆಸ್ಟ್ ತಿರಸ್ಕರಿಸಿ. ಹಣ ಪಡೆಯಲು PIN ಬೇಕಿಲ್ಲ.", "நீங்கள் தொடங்காத UPI கலெக்ட் கோரிக்கையை நிராகரியுங்கள். பணம் பெற PIN தேவையில்லை."], ["Don't install the app.", "ಆ್ಯಪ್ ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಬೇಡಿ. ಈಗಾಗಲೇ ಮಾಡಿದ್ದರೆ: ಮೊಬೈಲ್ ಡೇಟಾ ಆಫ್ ಮಾಡಿ, ಆ್ಯಪ್ ತೆಗೆದುಹಾಕಿ, ಬ್ಯಾಂಕ್‌ಗೆ ಕರೆ ಮಾಡಿ.", "ஆப்பை நிறுவாதீர்கள். ஏற்கனவே நிறுவியிருந்தால்: மொபைல் டேட்டாவை அணையுங்கள், ஆப்பை நீக்குங்கள், வங்கியை அழையுங்கள்."], ["Report the number/message on Sanchar Saathi", "ನಂಬರ್/ಸಂದೇಶವನ್ನು ಸಂಚಾರ್ ಸಾಥಿ → ಚಕ್ಷು (sancharsaathi.gov.in) ನಲ್ಲಿ ವರದಿ ಮಾಡಿ.", "எண்/செய்தியை சஞ்சார் சாத்தி → சக்ஷு (sancharsaathi.gov.in) இல் புகாரளியுங்கள்."], ["Lost money? Call 1930 immediately", "ಹಣ ಕಳೆದುಕೊಂಡಿರಾ? ತಕ್ಷಣ 1930 ಗೆ ಕರೆ ಮಾಡಿ (ಮೊದಲ ಗಂಟೆಗಳು ಮುಖ್ಯ) ಅಥವಾ cybercrime.gov.in ನಲ್ಲಿ ದೂರು ನೀಡಿ.", "பணம் இழந்தீர்களா? உடனே 1930 அழையுங்கள் (முதல் சில மணி நேரம் முக்கியம்) அல்லது cybercrime.gov.in இல் புகார் செய்யுங்கள்."],
    ["Never forward or read out an OTP", "OTP ಅಥವಾ 6 ಅಂಕಿಯ ಕೋಡ್ ಅನ್ನು ಎಂದಿಗೂ ಫಾರ್ವರ್ಡ್ ಮಾಡಬೇಡಿ, ಓದಿ ಹೇಳಬೇಡಿ. ಈ ಕೋಡ್‌ನಿಂದ ಖಾತೆ ಖಾಲಿಯಾಗಬಹುದು. ಕರೆ ಕಡಿತಗೊಳಿಸಿ, ಬ್ಯಾಂಕ್‌ನ ಸ್ವಂತ ಆ್ಯಪ್ ತೆರೆಯಿರಿ.", "OTP அல்லது 6 இலக்க குறியீட்டை அனுப்பவோ வாசித்துச் சொல்லவோ வேண்டாம். அந்தக் குறியீட்டால் கணக்கு காலியாகலாம். அழைப்பைத் துண்டித்து வங்கியின் சொந்த ஆப்பைத் திறங்கள்."],
    ["Do not pay a FASTag", "SMS ಲಿಂಕ್ ಮೂಲಕ FASTag, ಟೋಲ್ ಅಥವಾ ಚಲಾನ್ ದಂಡ ಪಾವತಿಸಬೇಡಿ. ಅಧಿಕೃತ IHMCL / Parivahan ಆ್ಯಪ್ ಅಥವಾ ವೆಬ್‌ಸೈಟ್‌ನಲ್ಲಿ ನೀವೇ ನೋಡಿ.", "SMS இணைப்பில் FASTag, டோல் அல்லது சாலன் அபராதம் செலுத்தாதீர்கள். அதிகாரப்பூர்வ IHMCL / Parivahan ஆப் அல்லது இணையதளத்தில் நீங்களே பாருங்கள்."],
    ["This looks like a family member", "ಹೊಸ ನಂಬರ್‌ನಿಂದ ಕುಟುಂಬದವರಂತೆ ನಟಿಸಿ ಹಣ ಕೇಳುತ್ತಿದೆ. ಹಣ ಕಳುಹಿಸುವ ಮೊದಲು ಅವರ ಹಳೆಯ ನಂಬರ್‌ಗೆ ಕರೆ ಮಾಡಿ.", "புதிய எண்ணிலிருந்து குடும்பத்தினர் போல நடித்து பணம் கேட்கிறது. பணம் அனுப்பும் முன் அவர்களின் பழைய எண்ணில் அழையுங்கள்."],
    ["Guaranteed high returns are a scam", "ಖಚಿತವಾದ ಅಧಿಕ ಲಾಭ ವಂಚನೆಯ ಮಾದರಿ. ನಿಜವಾದ ಬ್ಯಾಂಕ್ ಮತ್ತು SEBI ನೋಂದಾಯಿತ ಸಂಸ್ಥೆ ಪಕ್ಕಾ ಲಾಭ ಭರವಸೆ ನೀಡುವುದಿಲ್ಲ. ಹಣ ವರ್ಗಾವಣೆ ಮಾಡಬೇಡಿ.", "உத்தரவாத அதிக வருமானம் ஒரு மோசடி முறை. உண்மையான வங்கியும் SEBI பதிவு நிறுவனமும் உறுதி லாபம் சொல்வதில்லை. பணம் அனுப்பாதீர்கள்."],
    ["Do not pay a deposit", "ಪಾರ್ಟ್-ಟೈಮ್ ಟಾಸ್ಕ್ ಕೆಲಸಕ್ಕೆ ಠೇವಣಿ ಅಥವಾ ಶುಲ್ಕ ಕಟ್ಟಬೇಡಿ. ನಿಜವಾದ ಉದ್ಯೋಗದಾತರು ಸಂಪಾದನೆ ಆರಂಭಿಸಲು ಹಣ ಕೇಳುವುದಿಲ್ಲ.", "பகுதி நேர டாஸ்க் வேலைக்கு டெபாசிட் அல்லது கட்டணம் செலுத்தாதீர்கள். உண்மையான முதலாளிகள் சம்பாதிக்கத் தொடங்க பணம் கேட்க மாட்டார்கள்."],
    ["A real prize never needs", "ನಿಜವಾದ ಬಹುಮಾನಕ್ಕೆ ಪ್ರೊಸೆಸಿಂಗ್ ಶುಲ್ಕ ಅಥವಾ ಖಾಸಗಿ UPI ಪಾವತಿ ಬೇಕಿಲ್ಲ. ಕ್ಲೇಮ್ ಮಾಡಲು ಹಣ ಕೊಡಬೇಡಿ.", "உண்மையான பரிசுக்கு செயலாக்க கட்டணமோ தனிப்பட்ட UPI பணமோ தேவையில்லை. பெற பணம் செலுத்தாதீர்கள்."]];
  function adviceFor(verdict, type, signals) {
    const ids = new Set(signals.map((s) => s.id));
    const a = [];
    const push = (en, hi) => { const t = ADVICE_LOCAL.find((x) => en.startsWith(x[0])); a.push({ en, hi, kn: t ? t[1] : en, ta: t ? t[2] : en }); };
    if (verdict === "safe") {
      push("No common scam signs found. Still: never share OTP / PIN, and open your bank's app directly instead of links.", "आम ठगी संकेत नहीं मिले। फिर भी OTP / PIN कभी न बताएं, लिंक के बजाय सीधे बैंक का ऐप खोलें।");
      return a;
    }
    push("Do NOT click the link, call the number, or reply.", "लिंक पर क्लिक न करें, नंबर पर कॉल न करें, जवाब न दें।");
    push("Never share OTP, UPI PIN, CVV or passwords — with anyone.", "OTP, UPI PIN, CVV या पासवर्ड कभी किसी को न बताएं।");
    if (type === "otp" || ids.has("otp_ask")) push("Never forward or read out an OTP or 6-digit code. That code can empty your bank account. Hang up and open your bank's own app.", "OTP या 6 अंकों का कोड कभी आगे न भेजें और न पढ़कर बताएं। इस कोड से खाता खाली हो सकता है। कॉल काटें और बैंक का अपना ऐप खोलें।");
    if (type === "fastag") push("Do not pay a FASTag, toll or challan fine through an SMS link. Check the official IHMCL or Parivahan app yourself.", "SMS लिंक से FASTag, टोल या चालान का जुर्माना न भरें। आधिकारिक IHMCL या Parivahan ऐप पर खुद जाँचें।");
    if (type === "family") push("This looks like a family member on a new number asking for money and saying not to call. Call their old number before you send anything.", "यह नए नंबर से परिवार बनकर पैसे माँगने और कॉल न करने जैसा है। पैसे भेजने से पहले उनके पुराने नंबर पर कॉल करें।");
    if (type === "investment") push("Guaranteed high returns are a scam pattern. Real banks and SEBI-registered firms never promise a sure profit. Do not transfer money.", "गारंटी वाला ऊँचा रिटर्न ठगी का पैटर्न है। असली बैंक और SEBI-पंजीकृत संस्था पक्का मुनाफा नहीं वादा करती। पैसे ट्रांसफर न करें।");
    if (type === "job") push("Do not pay a deposit or fee for a part-time task job. Real employers do not ask you to pay to start earning.", "पार्ट-टाइम टास्क नौकरी के लिए डिपॉज़िट या फीस न दें। असली नियोक्ता कमाई शुरू करने के लिए पैसे नहीं माँगते।");
    if (type === "lottery") push("A real prize never needs a processing fee or a payment to a personal UPI. Do not pay to claim it.", "असली इनाम के लिए प्रोसेसिंग फीस या निजी UPI पर भुगतान नहीं लगता। क्लेम करने के लिए पैसे न दें।");
    if (type === "digital_arrest") push("Hang up. Police/CBI never do 'digital arrest' on video call. Talk to family, then call 1930.", "कॉल काटें। पुलिस/CBI वीडियो कॉल पर 'डिजिटल अरेस्ट' नहीं करती। परिवार से बात करें, फिर 1930 पर कॉल करें।");
    if (type === "kyc" || type === "electricity") push("Check directly: open your bank / electricity board's official app or website, or visit the branch.", "सीधे जाँचें: बैंक / बिजली विभाग का आधिकारिक ऐप या वेबसाइट खोलें, या शाखा जाएँ।");
    if (type === "upi" || ids.has("upi_collect")) push("Decline any UPI collect request you didn't start. Receiving money never needs your PIN.", "जो UPI कलेक्ट रिक्वेस्ट आपने शुरू नहीं की, उसे अस्वीकार करें। पैसे पाने में PIN नहीं लगता।");
    if (ids.has("remote_app") || ids.has("link_apk")) push("Don't install the app. If you already did: switch off mobile data, uninstall it, and call your bank.", "ऐप इंस्टॉल न करें। अगर कर लिया है: मोबाइल डेटा बंद करें, ऐप हटाएँ, बैंक को कॉल करें।");
    push("Report the number/message on Sanchar Saathi → Chakshu (sancharsaathi.gov.in).", "नंबर/संदेश को संचार साथी → चक्षु (sancharsaathi.gov.in) पर रिपोर्ट करें।");
    push("Lost money? Call 1930 immediately (the first hours matter) or file at cybercrime.gov.in.", "पैसे गए? तुरंत 1930 पर कॉल करें (शुरुआती घंटे अहम हैं) या cybercrime.gov.in पर शिकायत करें।");
    return a;
  }


  // ---- UPI ID / phone extraction (for lookups and pseudonymous report counts) ----
  const PHONE_RE = /(^|[^\d+])((?:\+?91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5})(?!\d)/g; // no lookbehind (older Safari)
  const UPI_ANY_RE = /\b([a-z0-9][a-z0-9._-]{1,255})@([a-z][a-z0-9]{1,63})\b(?!\.[a-z])/gi;
  function normalizeId(raw) {
    const s = String(raw || "").trim().toLowerCase();
    if (/^[a-z0-9][a-z0-9._-]{1,255}@[a-z][a-z0-9]{1,63}$/.test(s)) return { kind: "upi", value: s };
    const d = s.replace(/[\s().-]/g, "").replace(/^\+?91(?=\d{10}$)/, "").replace(/^0(?=\d{10}$)/, "");
    if (/^[6-9]\d{9}$/.test(d)) return { kind: "phone", value: d };
    if (/^1\d{3,5}$/.test(d)) return null; // short codes / helplines like 1930 are not suspects
    return null;
  }
  function extractIds(input) {
    const text = String(input || "").slice(0, 4000);
    const out = []; const seen = new Set();
    const push = (raw, start) => { const n = normalizeId(raw); if (n && !seen.has(n.kind + n.value)) { seen.add(n.kind + n.value); out.push({ ...n, raw, start, end: start + raw.length }); } };
    for (const m of text.matchAll(UPI_ANY_RE)) push(m[0], m.index);
    for (const m of text.matchAll(PHONE_RE)) push(m[2], m.index + m[1].length);
    return out.slice(0, 10);
  }
  const maskId = (n) => n.kind === "phone" ? n.value.slice(0, 2) + "XXXXXX" + n.value.slice(-2) : n.value.replace(/^(.{2}).*(@.*)$/, "$1***$2");

  // ---- Pre-filled complaint summary (user copies it into cybercrime.gov.in / tells 1930) ----
  const TYPE_EN = { kyc: "KYC / PAN / bank account block", electricity: "Electricity disconnection", parcel: "Parcel / customs", upi: "UPI collect / QR", lottery: "Lottery / prize", job: "Job / task scam", refund: "Fake refund", digital_arrest: "Digital arrest / impersonation of police", investment: "Investment / trading", loan: "Instant loan app", phishing_link: "Phishing link", apk: "Fake app / APK", otp: "OTP / bank impersonation", fastag: "FASTag / challan / toll", family: "Family impersonation (new number)", other: "Other online fraud" };
  function complaintSummary(input, result, opts) {
    const o = opts || {};
    const text = String(input || "").slice(0, 1500);
    const r = result || analyze(text);
    const ids = extractIds(text);
    const phones = ids.filter((x) => x.kind === "phone").map((x) => "+91 " + x.value);
    const upis = ids.filter((x) => x.kind === "upi").map((x) => x.value);
    const bad = (r.links || []).filter((l) => !l.official);
    const links = bad.map((l) => l.host);
    const urls = bad.map((l) => l.url || l.host);
    const when = (o.now || new Date()).toLocaleString("en-IN", { timeZone: "Asia/Kolkata", dateStyle: "medium", timeStyle: "short" }) + " IST";
    const lines = [
      "EMERGENCY — National Cyber Crime Helpline: call 1930 now if you lost money or shared an OTP (the first hours matter).",
      "1. Stop. Do not pay, click, install, or forward any code.",
      "2. If money moved or an OTP was shared, call 1930 and tell your bank from the number on your card.",
      "3. Keep this message. Paste the summary below into https://cybercrime.gov.in",
      "4. Report the caller or SMS on Sanchar Saathi → Chakshu (sancharsaathi.gov.in).",
      "",
      "CYBER FRAUD COMPLAINT SUMMARY (prepared with ScamShield)",
      "Date/time noted: " + when,
      "Received via: " + (o.channel || "SMS / WhatsApp / call"),
      "Suspected fraud type: " + (TYPE_EN[r.scamType] || TYPE_EN.other),
      "Suspect phone number(s): " + (phones.join(", ") || "-"),
      "Suspect UPI ID(s): " + (upis.join(", ") || "-"),
      "Suspicious link(s): " + (links.join(", ") || "-"),
      "Suspicious URL(s): " + (urls.join(", ") || "-"),
      "Money lost: " + (o.amount ? "Rs " + o.amount : "No / not yet (edit if you lost money: amount, date, bank, UTR/transaction ID)"),
      "Warning signs found: " + (r.signals.slice(0, 5).map((s) => s.en.split(/\.\s/)[0]).join("; ") || "-"),
      "ScamShield risk score: " + r.score + "/100",
    ];
    const anatomy = r.anatomy || {};
    if (anatomy.decodedText) lines.push("De-obfuscated reading: " + String(anatomy.decodedText).slice(0, 500));
    for (const d of anatomy.domains || []) lines.push("Spoofed domain: [" + (d.subdomain || d.brand) + "] looks like " + String(d.brand || "").toUpperCase() + " but the real website is [" + d.root + "]");
    for (const t of (anatomy.tricks || []).slice(0, 6)) lines.push("Obfuscation (" + t.kind + "): " + t.original + " → " + t.decoded);
    lines.push("", "Message received (exact text):", '"' + text + '"');
    return lines.join("\n");
  }

  const STRONG_TYPES = new Set(["digital_arrest", "family", "fastag", "kyc", "electricity", "parcel", "otp", "job", "investment", "upi"]);
  function parseModelVerdict(text) {
    const m = String(text || "").match(/\{[\s\S]*\}/);
    if (!m) return null;
    try {
      const o = JSON.parse(m[0]);
      if (!o || !["safe", "suspicious", "scam"].includes(o.verdict)) return null;
      return { verdict: o.verdict, scamType: typeof o.scamType === "string" ? o.scamType : null, reason: typeof o.reason === "string" ? o.reason.slice(0, 280) : "" };
    } catch { return null; }
  }
  function mergeGrayZone(result, ai) {
    if (!result || !ai || !ai.verdict) return result;
    const order = { safe: 0, suspicious: 1, scam: 2 };
    const cur = order[result.verdict] ?? 1;
    const next = order[ai.verdict] ?? cur;
    const out = Object.assign({}, result, { secondPass: Object.assign({}, result.secondPass || {}, { ran: true, source: "bedrock", bedrock: true, note: ai.reason || "", intents: (result.secondPass && result.secondPass.intents) || [] }) });
    if (next > cur) {
      out.verdict = ai.verdict;
      if (ai.verdict === "scam") out.score = Math.max(result.score, 72);
      else if (ai.verdict === "suspicious") out.score = Math.max(result.score, 40);
      if (ai.scamType && SCAM_TYPES.includes(ai.scamType) && !STRONG_TYPES.has(result.scamType) && (!result.scamType || result.scamType === "other" || result.scamType === "phishing_link")) out.scamType = ai.scamType;
    }
    if (out.signals && out.signals.length && out.verdict === "safe") { out.verdict = "suspicious"; out.score = Math.max(out.score || 0, 25); }
    if (STRONG_TYPES.has(result.scamType)) out.scamType = result.scamType;
    out.grayZone = false;
    if (out.verdict !== result.verdict || out.scamType !== result.scamType) out.advice = adviceFor(out.verdict, out.scamType, out.signals || []);
    return out;
  }

  const SCAM_TYPES = ["kyc", "electricity", "parcel", "upi", "lottery", "job", "refund", "digital_arrest", "investment", "loan", "phishing_link", "apk", "otp", "fastag", "family", "other"];
  const api = { analyze, analyzeLinks, extractIds, normalizeId, maskId, complaintSummary, SCAM_TYPES, RULES, deobfuscate, mergeGrayZone, parseModelVerdict };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.Detector = api;
})(typeof window !== "undefined" ? window : globalThis);
