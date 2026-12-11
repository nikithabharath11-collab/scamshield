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
      id: "job_task", type: "job", weight: 62,
      re: [/(work\s*from\s*home|part[\s-]*time\s*(job|work)|daily\s*(income|earning|salary)|earn\s*(rs\.?|₹|inr)?\s*\d[\d,]*.{0,20}(day|daily|per|week|hour))/i,
           /(like|subscribe).{0,20}(youtube|videos|posts)|rate\s*(hotels|products|movies)|google\s*reviews?.{0,20}(earn|pay)|telegram.{0,30}(task|job|group)|prepaid\s*task|per\s*task/i,
           /(घर\s*बैठे|पार्ट\s*टाइम).{0,30}(कमाएं|कमाई|नौकरी)/],
      en: "Easy-money job / 'task' offer (like videos, rate hotels). These end with you paying a 'deposit' you never get back.",
      hi: "आसान कमाई वाली नौकरी / 'टास्क' (वीडियो लाइक, होटल रेटिंग)। अंत में 'डिपॉज़िट' माँगा जाता है जो वापस नहीं मिलता।",
    },
    {
      id: "refund", type: "refund", weight: 25,
      re: [/(refund|reversal|excess\s*(amount|payment)|wrong(ly)?\s*(sent|transferred|credited)|income\s*tax\s*refund|cashback\s*of)/i,
           /(sent|transferred|credited|paid).{0,40}by\s*mistake|by\s*mistake.{0,50}(refund|money|amount|rupee|rs\.?|₹|upi|payment)/i,
           /(रिफंड|गलती\s*से\s*(भेज|ट्रांसफर))/],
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
      id: "otp_ask", type: "otp", weight: 74,
      re: [/(share|send|tell|forward|provide|give|read\s*out|whatsapp|batao|bataye|bataiye|bhejo|bhejiye|bhej\s*do).{0,48}\b(otp|one[\s-]*time(?:\s*password)?|verification\s*code|(?:6|six)[\s-]*digit(?:\s*(?:code|otp|pin))?|upi\s*pin|atm\s*pin|cvv|m-?pin)\b/i,
           /\b(otp|one[\s-]*time(?:\s*password)?|verification\s*code|(?:6|six)[\s-]*digit(?:\s*(?:code|otp|pin))?|upi\s*pin|cvv|m-?pin)\b.{0,60}(share|send|tell|forward|provide|give|whatsapp|batao|bataye|bhejo|bhejiye|bhej\s*do)/i,
           /(tell\s*me|read\s*(me|out)|forward)\s*(the\s*)?(code|otp)\b/i,
           /\b(code|otp)\s*(you|u)\s*(just\s*)?(receive|received|got|get)\b/i,
           /(sent|sending|send).{0,40}((?:6|six)[\s-]*digit(?:\s*code)?|otp|verification\s*code).{0,48}(mistake|forward|share|whatsapp)/i,
           /((?:6|six)[\s-]*digit(?:\s*code)?).{0,60}(forward|share|send|tell|whatsapp)/i,
           /(ओटीपी|OTP|पिन).{0,30}(बताएं|बताइए|बताओ|भेजें|भेजो|शेयर|फॉरवर्ड)/],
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
    {
      id: "fastag", type: "fastag", weight: 64,
      re: [/(fastag|fast[\s-]*tag|nhai).{0,80}(deactivat|block|blocked|suspend|expir|recharge|renew|penalty|penalt|challan|blacklist|kyc|unpaid)/i,
           /(toll(\s*plaza)?|e-?challan|traffic\s*challan|pending\s*challan).{0,70}(pay|penalty|pending|unpaid|link|fastag|vehicle|rc\b|recharge)/i,
           /(recharge|avoid).{0,40}(penalty|challan).{0,40}(fastag|toll|vehicle)/i,
           /(फास्टैग|फास्ट\s*टैग).{0,40}(बंद|ब्लॉक|रिचार्ज|जुर्माना|चालान)/],
      en: "FASTag, toll or challan threat. NHAI and banks never ask you to recharge or pay a penalty through an SMS or WhatsApp link.",
      hi: "FASTag / टोल / चालान की धमकी। NHAI और बैंक SMS या WhatsApp लिंक से रिचार्ज या जुर्माना नहीं भरवाते।",
      kn: "FASTag / ಟೋಲ್ / ಚಲನ್ ಬೆದರಿಕೆ. NHAI ಮತ್ತು ಬ್ಯಾಂಕ್‌ಗಳು SMS ಅಥವಾ WhatsApp ಲಿಂಕ್ ಮೂಲಕ ರೀಚಾರ್ಜ್ ಅಥವಾ ದಂಡ ಕೇಳುವುದಿಲ್ಲ.",
      ta: "FASTag / டோல் / சலான் மிரட்டல். NHAI மற்றும் வங்கிகள் SMS அல்லது WhatsApp இணைப்பில் ரீசார்ஜ் அல்லது அபராதம் கேட்காது.",
    },
    {
      id: "investment_guaranteed", type: "investment", weight: 68,
      re: [/guaranteed.{0,40}(\d+\s*%|returns?|profit|income|double)/i,
           /\b\d{2,}\s*%\s*(returns?|profit|roi|gains?|per\s*(day|month|week))/i,
           /double\s*(your\s*)?(money|investment|capital|returns?)/i,
           /(गारंटी|गारंटीड).{0,30}(रिटर्न|मुनाफा|लाभ)|पैसा\s*डबल/],
      en: "Guaranteed or sky-high returns (such as 300%) are an investment scam. Real products never promise this.",
      hi: "गारंटीड या आसमान-छू रिटर्न (जैसे 300%) निवेश ठगी है। असली योजना ऐसा वादा नहीं करती।",
      kn: "ಖಚಿತ ಅಥವಾ ಆಕಾಶಕ್ಕೇರುವ ಲಾಭ (ಉದಾ. 300%) ಹೂಡಿಕೆ ವಂಚನೆ. ನಿಜವಾದ ಯೋಜನೆ ಇದನ್ನು ಭರವಸೆ ನೀಡುವುದಿಲ್ಲ.",
      ta: "உத்தரவாத அல்லது வானளாவிய வருமானம் (உதா. 300%) முதலீட்டு மோசடி. உண்மையான திட்டம் இதை வாக்குறுதி அளிக்காது.",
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
  };
  const URL_RE = /\b((?:https?:\/\/|www\.)[^\s<>"']+|(?:[a-z0-9-]+\.)+(?:[a-z]{2,24})(?:\/[^\s<>"']*)?)/gi;
  const MULTI_SUFFIX = new Set(["co.in", "com.in", "gov.in", "nic.in", "ac.in", "org.in", "net.in", "gen.in", "firm.in", "bank.in", "ernet.in", "res.in", "co.uk", "com.au"]);
  const SPACED_OK = new Set("sbi otp kyc upi hdfc icici axis kotak paytm phonepe https http www pin cvv pan atm cbi fir apk neft imps fastag nhai yono bank gpay irctc trai ekyc aadhaar aadhar mpin blocked account verify login suspend update urgent recharge penalty challan toll winner prize amazon".split(/\s+/));
  const HOMO = { "а": "a", "А": "A", "е": "e", "Е": "E", "о": "o", "О": "O", "р": "p", "Р": "P", "с": "c", "С": "C", "у": "y", "У": "Y", "х": "x", "Х": "X", "і": "i", "І": "I", "ѕ": "s", "Ѕ": "S", "һ": "h", "Һ": "H", "ј": "j", "Ј": "J" };
  const ZW_RE = /[\u200B-\u200D\uFEFF\u2060\u00AD\u180E\u2066-\u2069]/;

  function registrableDomain(host) {
    const parts = String(host || "").split(".").filter(Boolean);
    if (parts.length < 2) return host;
    const last2 = parts.slice(-2).join(".");
    if (MULTI_SUFFIX.has(last2) && parts.length >= 3) return parts.slice(-3).join(".");
    return last2;
  }

  // Collapse spaced-out letters, leetspeak and invisible characters before rules run.
  // map[i] is the original index of normalized character i, so highlights stay on the real text.
  function normalizeText(original) {
    const src = String(original || "");
    const tricks = [];
    const chars = [];
    let zw = 0, homo = 0;
    for (let i = 0; i < src.length; i++) {
      const ch = src[i];
      if (ZW_RE.test(ch)) { zw++; continue; }
      if (HOMO[ch]) { homo++; chars.push({ ch: HOMO[ch], i }); }
      else chars.push({ ch, i });
    }
    if (zw) tricks.push({ kind: "zero-width", original: zw + " hidden character" + (zw > 1 ? "s" : ""), decoded: "removed" });
    if (homo) tricks.push({ kind: "homoglyph", original: homo + " look-alike letter" + (homo > 1 ? "s" : ""), decoded: "Latin" });
    let s = chars.map((c) => c.ch).join("");
    let map = chars.map((c) => c.i);

    const isSep = (ch) => !!ch && /[.·•\-\s]/.test(ch);
    const isAlnum = (ch) => !!ch && /[A-Za-z0-9]/.test(ch);
    // Single letters split by spaces or dots (S B I, K.Y.C, h t t p s) — not the next real word.
    {
      const out = []; const outMap = [];
      let i = 0;
      while (i < s.length) {
        let run = null;
        if (isAlnum(s[i]) && (i === 0 || !isAlnum(s[i - 1]))) {
          const idxs = [i];
          let j = i;
          while (isSep(s[j + 1]) && isAlnum(s[j + 2]) && !isAlnum(s[j + 3])) { j += 2; idxs.push(j); }
          if (idxs.length >= 3) {
            const joined = idxs.map((p) => s[p]).join("");
            if (SPACED_OK.has(joined.toLowerCase())) run = { idxs, joined, end: idxs[idxs.length - 1] + 1 };
          }
        }
        if (!run) { out.push(s[i]); outMap.push(map[i]); i++; continue; }
        const oStart = map[run.idxs[0]];
        const oEnd = map[run.idxs[run.idxs.length - 1]] + 1;
        tricks.push({ kind: "spaced", original: src.slice(oStart, oEnd), decoded: run.joined, start: oStart });
        for (const p of run.idxs) { out.push(s[p]); outMap.push(map[p]); }
        i = run.end;
      }
      s = out.join(""); map = outMap;
    }

    const collapse = (re, accept) => {
      const out = []; const outMap = []; let last = 0; let m;
      re.lastIndex = 0;
      while ((m = re.exec(s))) {
        const rep = accept(m);
        if (!rep) continue;
        for (let k = last; k < m.index; k++) { out.push(s[k]); outMap.push(map[k]); }
        const oStart = map[m.index];
        const oEnd = map[m.index + m[0].length - 1] + 1;
        tricks.push({ kind: rep.kind, original: src.slice(oStart, oEnd), decoded: rep.text, start: oStart });
        for (let k = 0; k < rep.text.length; k++) {
          const srcPos = m.index + (rep.mapAt ? rep.mapAt(k, m[0]) : k);
          out.push(rep.text[k]);
          outMap.push(map[Math.min(m.index + m[0].length - 1, srcPos)]);
        }
        last = m.index + m[0].length;
      }
      for (let k = last; k < s.length; k++) { out.push(s[k]); outMap.push(map[k]); }
      s = out.join(""); map = outMap;
    };

    collapse(/https?\s*:\s*\/\s*\//gi, (m) => {
      if (!/\s/.test(m[0])) return null;
      const rep = /^https/i.test(m[0]) ? "https://" : "http://";
      return { kind: "spaced", text: rep, mapAt: (k) => Math.round(k * (m[0].length - 1) / Math.max(1, rep.length - 1)) };
    });
    const leet = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a", "$": "s" };
    collapse(/[A-Za-z0-9$]{4,}/g, (m) => {
      const token = m[0];
      if (token.includes("@")) return null;
      if (!/[A-Za-z]/.test(token) || !/[0-9$]/.test(token)) return null;
      let decoded = "", changed = false;
      for (let k = 0; k < token.length; k++) {
        const mid = leet[token[k]];
        const prev = token[k - 1], next = token[k + 1];
        if (mid && prev && next && /[A-Za-z]/.test(prev) && /[A-Za-z]/.test(next)) { decoded += mid; changed = true; }
        else decoded += token[k];
      }
      if (!changed) return null;
      if (!/(block|kyc|otp|suspend|verif|login|deactiv|expir|account|secure|bank|fastag|challan|prize|winner)/i.test(decoded) && !SPACED_OK.has(decoded.toLowerCase())) return null;
      return { kind: "leet", text: decoded, mapAt: (k) => k };
    });
    return { text: s, map, tricks, original: src };
  }

  function negated(text, index, len) {
    const blob = text.slice(Math.max(0, index - 42), index + (len || 0));
    return /(do\s*not|don'?t|never|not\s*to)\s+(?:share|forward|send|give|disclose)\b/i.test(blob)
      || /(never|do\s*not|don'?t)\s+share\b/i.test(blob)
      || /(मत|न\s*करें|कभी\s*न|ಬೇಡಿ|ಬೇಡ|ಯಾರಿಗೂ|வேண்டாம்|யாரிடமும்|பகிர\s*வேண்டாம்|ಹಂಚಿಕೊಳ್ಳಬೇಡ)/.test(blob);
  }

  function hostOf(u) {
    let s = u.replace(/^[("'[]+/, "").replace(/[)"'.,!?\]]+$/, "");
    if (!/^https?:\/\//i.test(s)) s = "http://" + s;
    try { return { url: s, host: new URL(s).hostname.toLowerCase(), https: /^https:/i.test(u) }; } catch { return null; }
  }
  const endsWithDomain = (host, d) => host === d || host.endsWith("." + d);

  function analyzeLinks(text) {
    const found = [];
    const seen = new Set();
    const re = new RegExp(URL_RE.source, "gi");
    for (const m of text.matchAll(re)) {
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
      const root = registrableDomain(h.host);
      const parts = h.host.split(".");
      const subLabels = parts.slice(0, Math.max(0, parts.length - root.split(".").length)).filter((l) => l && l !== "www");
      let spoofBrand = null;
      if (SHORTENERS.some((d) => endsWithDomain(h.host, d))) flags.push("shortener");
      if (/^\d+\.\d+\.\d+\.\d+$/.test(h.host)) flags.push("ip");
      if (h.host.includes("xn--")) flags.push("punycode");
      if (!official && RISKY_TLDS.includes(tld)) flags.push("risky_tld");
      if (!official) {
        for (const lab of subLabels) {
          const flatLab = lab.replace(/[^a-z0-9]/g, "");
          const brand = Object.keys(OFFICIAL).find((b) => flatLab.includes(b));
          if (brand) { spoofBrand = brand; break; }
        }
        // A bank name hiding in a subdomain of an unrelated root (onlinesbi.sbi.secure-kyc.com) is a spoof.
        if (spoofBrand) flags.push("spoofed:" + spoofBrand);
        else {
          const flat = h.host.replace(/[-.]/g, "");
          const brand = Object.keys(OFFICIAL).find((b) => flat.includes(b));
          if (brand) flags.push("lookalike:" + brand);
        }
      }
      if (/\.apk(\b|$)/i.test(h.url)) flags.push("apk");
      if (!official && (h.host.match(/-/g) || []).length >= 2) flags.push("many_hyphens");
      found.push({ text: raw, index: m.index, host: h.host, official, flags, root, spoofBrand, subLabels });
    }
    return found;
  }

  const LINK_SIGNALS = {
    shortener: { w: 20, en: "Uses a short link that hides the real website.", hi: "छोटा लिंक इस्तेमाल करता है जो असली वेबसाइट छिपाता है।", kn: "ಹಿಂದಿನ ನಿಜವಾದ ವೆಬ್‌ಸೈಟ್ ಮರೆಮಾಡುವ ಶಾರ್ಟ್ ಲಿಂಕ್.", ta: "உண்மையான இணையதளத்தை மறைக்கும் சுருக்கு இணைப்பு." },
    ip: { w: 30, en: "Link is a raw IP address, not a real website name.", hi: "लिंक वेबसाइट नाम नहीं, सीधा IP पता है।", kn: "ಲಿಂಕ್ ವೆಬ್‌ಸೈಟ್ ಹೆಸರಲ್ಲ, ನೇರ IP ವಿಳಾಸ.", ta: "இணைப்பு இணையதளப் பெயர் அல்ல, நேரடி IP முகவரி." },
    punycode: { w: 30, en: "Link uses look-alike characters to imitate a real site.", hi: "लिंक असली साइट जैसे दिखने वाले अक्षरों का उपयोग करता है।", kn: "ನಿಜವಾದ ಸೈಟ್‌ನಂತೆ ಕಾಣುವ ಅಕ್ಷರಗಳನ್ನು ಬಳಸುತ್ತದೆ.", ta: "உண்மையான தளம் போல் தோன்றும் எழுத்துகளைப் பயன்படுத்துகிறது." },
    risky_tld: { w: 20, en: "Website ending (.xyz, .top, .click…) is commonly used by scam sites.", hi: "वेबसाइट का अंत (.xyz, .top, .click…) अक्सर ठगी साइटों में होता है।", kn: "(.xyz, .top, .click…) ಎಂದು ಕೊನೆಗೊಳ್ಳುವ ವೆಬ್‌ಸೈಟ್‌ಗಳು ಹೆಚ್ಚಾಗಿ ವಂಚನೆ ಸೈಟ್‌ಗಳು.", ta: "(.xyz, .top, .click…) என முடியும் இணையதளங்கள் பெரும்பாலும் மோசடி தளங்கள்." },
    lookalike: { w: 35, en: "Fake look-alike of a real brand's website", hi: "असली ब्रांड की वेबसाइट की नकल", kn: "ನಿಜವಾದ ಬ್ರ್ಯಾಂಡ್ ವೆಬ್‌ಸೈಟ್‌ನ ನಕಲು", ta: "உண்மையான பிராண்ட் இணையதளத்தின் போலி" },
    spoofed: { w: 72, en: "A known bank or UPI brand appears only as a subdomain. The real website (the root domain) is not that brand.", hi: "बैंक/UPI का नाम सिर्फ़ सबडोमेन में है। असली वेबसाइट (रूट डोमेन) वह ब्रांड नहीं है।", kn: "ಬ್ಯಾಂಕ್ / UPI ಹೆಸರು ಕೇವಲ ಸಬ್‌ಡೊಮೇನ್‌ನಲ್ಲಿದೆ. ನಿಜವಾದ ಸೈಟ್ (ರೂಟ್ ಡೊಮೇನ್) ಆ ಬ್ರ್ಯಾಂಡ್ ಅಲ್ಲ.", ta: "வங்கி / UPI பெயர் துணை டொமைனில் மட்டும் உள்ளது. உண்மையான தளம் (ரூட் டொமைன்) அந்த பிராண்ட் அல்ல." },
    apk: { w: 45, en: "Link downloads an Android app (.apk) from outside the Play Store.", hi: "लिंक Play Store के बाहर से Android ऐप (.apk) डाउनलोड करता है।", kn: "ಲಿಂಕ್ Play Store ಹೊರಗಿನಿಂದ Android ಆ್ಯಪ್ (.apk) ಡೌನ್‌ಲೋಡ್ ಮಾಡುತ್ತದೆ.", ta: "இணைப்பு Play Store-க்கு வெளியே Android ஆப் (.apk) பதிவிறக்குகிறது." },
    many_hyphens: { w: 10, en: "Odd website name with many hyphens.", hi: "कई हाइफ़न वाला अजीब वेबसाइट नाम।", kn: "ಹಲವು ಹೈಫನ್‌ಗಳಿರುವ ವಿಚಿತ್ರ ವೆಬ್‌ಸೈಟ್ ಹೆಸರು.", ta: "பல ஹைஃபன்கள் கொண்ட வித்தியாசமான இணையதளப் பெயர்." },
  };

  const UPI_ID_RE = /\b[a-z0-9._-]{2,}@(?:ok)?(?:ybl|upi|paytm|ibl|axl|sbi|icici|hdfcbank|apl|kotak|axisbank|oksbi|okaxis|okhdfcbank|okicici|freecharge|airtel|jio|waicici|yesbank|pthdfc|ptsbi|ptyes|ptaxis)\b/i;

  function fromNorm(norm, index, length) {
    if (index == null || index < 0 || !norm.map.length) return { start: -1, text: "" };
    const start = norm.map[Math.min(index, norm.map.length - 1)];
    const endI = Math.min(norm.map.length - 1, index + Math.max(0, (length || 1) - 1));
    const end = norm.map[endI] + 1;
    return { start, text: norm.original.slice(start, end) };
  }

  function familyWeight(text) {
    const greet = /(hi|hello|hey|dear)\s+(papa|dad|daddy|father|mom|mummy|mumma|mama|maa|amma|ammi|appa|anna|bhai|didi)\b/i.test(text);
    const newNum = /(new|naya|नया)\s*(sim|number|no\b|mobile|phone|नंबर|नम्बर)/i.test(text);
    const noCall = /(don'?t|do\s+not)\s+(call|phone|contact|dial)\b/i.test(text) || /कॉल\s*मत|फोन\s*मत/.test(text);
    const money = /₹\s*[\d,]+/.test(text) || /\b(?:rs\.?|inr)\s*[\d,]+/i.test(text) || /(send|transfer|pay|bhej|भेज).{0,48}(₹|rs\.?|inr|rupee|upi|money|पैसे)/i.test(text);
    const n = [greet, newNum, noCall, money].filter(Boolean).length;
    if (money && (newNum || greet) && (noCall || newNum) && n >= 3) return 74;
    return 0;
  }

  function contextualHybrid(text, links) {
    const tags = new Set();
    if (/(otp|one[\s-]*time|verification\s*code|(?:6|six)[\s-]*digit|\bcode\s+you\b)/i.test(text)) tags.add("code");
    if (/(send|transfer|pay|bhej).{0,40}(₹|rs\.?|upi|money)|₹\s*[\d,]+|\bupi\b/i.test(text)) tags.add("money");
    if (/(don'?t|do\s+not)\s+(call|share|tell)\b/i.test(text)) tags.add("secrecy");
    if (/new\s*(number|sim|no\b)/i.test(text)) tags.add("new_number");
    if (/\b(papa|mummy|mom|dad|amma|appa)\b/i.test(text)) tags.add("family");
    if (/fastag|fast[\s-]*tag|e-?challan|\btoll\b|nhai/i.test(text)) tags.add("fastag");
    if (/\b(kyc|blocked|suspended|deactivat)/i.test(text)) tags.add("account_threat");
    if (/(lottery|kbc|lucky\s*draw|you\s+won|\bprize\b|reward\s*points)/i.test(text)) tags.add("prize");
    if (/(processing|registration|activation|clearance)\s*(fee|charge)|pay\s+(a\s+)?fee/i.test(text)) tags.add("fee");
    if (/(part[\s-]*time|work\s*from\s*home|prepaid\s*task|task\s*job|earn\s*(rs|₹|\d))/i.test(text)) tags.add("job");
    if (/guaranteed|\b\d{2,}\s*%\s*(return|profit)/i.test(text)) tags.add("returns");
    if (/\b(sbi|hdfc|icici|axis\s*bank|kotak|paytm|phonepe|yono)\b/i.test(text)) tags.add("brand");
    if ((links || []).some((l) => !l.official)) tags.add("link");
    if (/\b(urgent|immediately|act\s*now|last\s*chance)\b/i.test(text)) tags.add("urgency");
    const pairs = [["code", "brand", 22], ["family", "money", 24], ["new_number", "money", 24], ["new_number", "secrecy", 16], ["secrecy", "money", 20], ["fastag", "link", 24], ["prize", "fee", 22], ["job", "link", 14], ["returns", "brand", 20], ["account_threat", "link", 18], ["account_threat", "code", 18], ["code", "secrecy", 18]];
    const hit = [];
    let boost = 0;
    for (const [a, b, w] of pairs) if (tags.has(a) && tags.has(b)) { hit.push(a + "+" + b); boost += w; }
    boost = Math.min(28, boost);
    const note = hit.length
      ? "Second pass found risky intent combinations: " + hit.join(", ") + "."
      : "Second pass ran. No extra high-risk intent combination, so the first-pass score stands.";
    return {
      tags: [...tags], pairs: hit, boost, note,
      en: hit.length ? note : "",
      hi: hit.length ? "दूसरी जाँच में जोखिम भरे इरादे एक साथ मिले: " + hit.join(", ") + "।" : "",
      kn: hit.length ? "ಎರಡನೇ ಪರಿಶೀಲನೆಯಲ್ಲಿ ಅಪಾಯದ ಉದ್ದೇಶಗಳು ಒಟ್ಟಿಗೆ ಕಂಡುಬಂದಿವೆ: " + hit.join(", ") + "." : "",
      ta: hit.length ? "இரண்டாம் சரிபார்ப்பில் ஆபத்தான நோக்கங்கள் சேர்ந்துள்ளன: " + hit.join(", ") + "." : "",
    };
  }

  function scoreSignals(list) {
    const sorted = [...list].sort((a, b) => b.weight - a.weight);
    let score = 0;
    sorted.forEach((s, i) => { score += i === 0 ? s.weight : s.weight * 0.7; });
    if (sorted.length >= 3) score += 10;
    const ids = new Set(sorted.map((s) => s.id));
    if (ids.has("lottery_prize") && (ids.has("advance_fee") || ids.has("upi_id_pay"))) score += 14;
    if (ids.has("job_task") && ids.has("advance_fee")) score += 8;
    if (list.length && score < 25) score = 25;
    return { sorted, score: Math.min(100, Math.round(score)) };
  }

  function pickType(signals, verdict) {
    const typed = signals.filter((s) => s.type).sort((a, b) => b.weight - a.weight);
    const types = new Set(typed.map((s) => s.type));
    const otp = types.has("otp") || signals.some((s) => s.id === "otp_ask");
    if (!typed.length && !otp) {
      if (signals.some((s) => String(s.id).startsWith("link_"))) return "phishing_link";
      if (!signals.length || verdict === "safe") return null;
      return "other";
    }
    let type = typed.length ? typed[0].type : "otp";
    // Asking for an OTP / 6-digit code is the scam, even if a refund, lottery or UPI phrase also matched.
    if (otp && (type === "refund" || type === "lottery" || type === "upi" || type === "investment")) type = "otp";
    // "Share the OTP for KYC verification" stays a KYC scam so the advice matches the threat.
    if (otp && types.has("kyc")) type = "kyc";
    if (types.has("family") && (type === "upi" || type === "refund")) type = "family";
    if (types.has("fastag")) type = "fastag";
    if (types.has("digital_arrest")) type = "digital_arrest";
    return type;
  }

  // ---- Main -----------------------------------------------------------------
  function analyze(input) {
    const original = String(input || "").slice(0, 4000);
    const norm = normalizeText(original);
    const text = norm.text;
    const signals = [];
    const add = (id, type, weight, en, hi, match, start, kn, ta) => signals.push({ id, type, weight, en, hi, kn: kn || en, ta: ta || en, match: match ? String(match).slice(0, 80) : null,
      span: match && start >= 0 ? [start, start + String(match).length] : null });

    for (const r of RULES) {
      for (const re of r.re) {
        const m = text.match(re);
        if (!m) continue;
        if (r.negate && negated(text, m.index, m[0].length)) continue;
        const loc = fromNorm(norm, m.index, m[0].length);
        add(r.id, r.type, r.weight, r.en, r.hi, loc.text || m[0], loc.start, r.kn, r.ta);
        break; // each rule counts once
      }
    }

    const linksNorm = analyzeLinks(text);
    const links = linksNorm.map((l) => {
      const loc = fromNorm(norm, l.index, l.text.length);
      return { ...l, index: loc.start >= 0 ? loc.start : l.index, text: loc.text || l.text };
    });
    for (const l of links) {
      if (!l.spoofBrand) continue;
      norm.tricks.push({ kind: "spoofed_domain", host: l.host, brand: l.spoofBrand, subdomain: (l.subLabels || []).join("."), root: l.root, original: l.host, decoded: l.root, start: l.index });
    }
    const linkFlagsSeen = new Set();
    for (const l of links) {
      for (const f of l.flags) {
        const [k, brand] = f.split(":");
        if (linkFlagsSeen.has(k)) continue;
        linkFlagsSeen.add(k);
        const s = LINK_SIGNALS[k];
        const sfx = k === "spoofed"
          ? " [spoofed brand subdomain: " + ((l.subLabels || []).join(".") || (brand || "").toUpperCase()) + "] vs [actual untrusted root: " + l.root + "]"
          : (brand ? " (" + brand.toUpperCase() + "): " + l.host : "");
        add("link_" + k, k === "apk" ? "apk" : null, s.w, s.en + sfx, s.hi + sfx, l.text, l.index, s.kn + sfx, s.ta + sfx);
      }
    }
    const unknownLinks = links.filter((l) => !l.official);
    if (unknownLinks.length && signals.length && !linkFlagsSeen.size) {
      add("link_unknown", null, 10, "Contains a link to an unknown website together with other warning signs.", "अन्य चेतावनी संकेतों के साथ अनजान वेबसाइट का लिंक।", unknownLinks[0].text, unknownLinks[0].index, "ಇತರ ಎಚ್ಚರಿಕೆ ಸಂಕೇತಗಳ ಜೊತೆಗೆ ಅಪರಿಚಿತ ವೆಬ್‌ಸೈಟ್ ಲಿಂಕ್.", "பிற எச்சரிக்கை அறிகுறிகளுடன் அறியப்படாத இணையதள இணைப்பு.");
    }

    const upi = text.match(UPI_ID_RE);
    if (upi && /(pay|send|transfer|fee|charge|deposit|refund|bhej|भेज|शुल्क|ಪಾವತಿ|ಕಳುಹಿಸಿ|ಶುಲ್ಕ|செலுத்த|அனுப்ப|கட்டணம்)/i.test(text)) {
      const loc = fromNorm(norm, upi.index, upi[0].length);
      add("upi_id_pay", "upi", 20, "Asks you to pay a personal UPI ID (" + upi[0] + "). Government offices and companies don't collect fees this way.", "निजी UPI ID (" + upi[0] + ") पर भुगतान माँगता है। सरकारी दफ़्तर/कंपनियाँ ऐसे फीस नहीं लेतीं।", loc.text || upi[0], loc.start,
        "ಖಾಸಗಿ UPI ID (" + upi[0] + ") ಗೆ ಪಾವತಿಸಲು ಹೇಳುತ್ತದೆ. ಸರ್ಕಾರಿ ಕಚೇರಿ/ಕಂಪನಿಗಳು ಹೀಗೆ ಶುಲ್ಕ ಪಡೆಯುವುದಿಲ್ಲ.", "தனிப்பட்ட UPI ID (" + upi[0] + ") க்கு பணம் செலுத்தச் சொல்கிறது. அரசு அலுவலகங்கள்/நிறுவனங்கள் இப்படி கட்டணம் வாங்காது.");
    }

    const fw = familyWeight(text);
    if (fw) {
      const anchor = text.match(/new\s+(?:sim|number|no\b|mobile|phone)|hi\s+(?:papa|mom|mummy|dad)|don'?t\s+call|₹\s*[\d,]+/i);
      const loc = anchor ? fromNorm(norm, anchor.index, anchor[0].length) : { start: 0, text: original.slice(0, 24) };
      add("family_impersonation", "family", fw, "Family 'new number' impersonation: a relative asks you not to call and to send money or pay a UPI ID. Call them back on the number already saved in your phone.", "परिवार का 'नया नंबर' नाटक: रिश्तेदार कॉल न करने और पैसे/UPI भेजने को कहता है। फ़ोन में सेव पुराने नंबर पर खुद कॉल करें।", loc.text, loc.start,
        "ಕುಟುಂಬದ 'ಹೊಸ ನಂಬರ್' ನಟನೆ: ಕರೆ ಮಾಡಬೇಡಿ ಎಂದು ಹೇಳಿ ಹಣ / UPI ಕೇಳುತ್ತಾರೆ. ಫೋನ್‌ನಲ್ಲಿ ಈಗಾಗಲೇ ಉಳಿಸಿರುವ ನಂಬರ್‌ಗೆ ನೀವೇ ಕರೆ ಮಾಡಿ.",
        "குடும்ப 'புதிய எண்' நாடகம்: அழைக்க வேண்டாம் என்று சொல்லி பணம் / UPI கேட்பார்கள். போனில் ஏற்கனவே சேமித்த எண்ணுக்கு நீங்களே அழையுங்கள்.");
    }

    const obf = norm.tricks.filter((t) => t.kind !== "spoofed_domain" && t.original && typeof t.start === "number");
    if (obf.length && signals.length) {
      const shown = obf.slice(0, 3).map((t) => t.original + " → " + t.decoded).join(", ");
      add("obfuscation", null, 46, "The message disguises scam words (" + shown + ") with spaces, look-alike digits or hidden characters.", "संदेश ठगी के शब्द छिपाता है (" + shown + ") — स्पेस, मिलते-जुलते अंक या छिपे अक्षरों से।", obf[0].original, obf[0].start,
        "ಸಂದೇಶ ವಂಚನೆಯ ಪದಗಳನ್ನು ಅಂತರ, ಕಾಣಿಸುವ ಅಂಕಿಗಳು ಅಥವಾ ಮರೆಯಾದ ಅಕ್ಷರಗಳಿಂದ ಮರೆಮಾಚುತ್ತದೆ (" + shown + ").",
        "செய்தி இடைவெளி, போலி எண்கள் அல்லது மறைந்த எழுத்துகளால் மோசடி சொற்களை மறைக்கிறது (" + shown + ").");
    }

    let { sorted, score } = scoreSignals(signals);
    const preHybrid = score;
    let hybrid = { triggered: false, source: "none", pairs: [], boost: 0, tags: [], note: "" };
    if (preHybrid >= 20 && preHybrid <= 60) {
      const h = contextualHybrid(text, links);
      hybrid = { triggered: true, source: "local", pairs: h.pairs, boost: 0, tags: h.tags, note: h.note };
      if (h.boost && h.en) {
        const anchor = text.match(/otp|kyc|upi|fee|papa|fastag|prize|urgent|http|return|job|blocked/i);
        const loc = anchor ? fromNorm(norm, anchor.index, anchor[0].length) : { start: 0, text: original.slice(0, 12) || " " };
        add("hybrid_context", null, h.boost, h.en, h.hi, loc.text || anchor[0], loc.start, h.kn, h.ta);
        const again = scoreSignals(signals);
        sorted = again.sorted;
        score = again.score;
        hybrid.boost = score - preHybrid;
      }
    }
    // A red flag is never a green "looks safe" result.
    let verdict = !signals.length ? "safe" : score >= 60 ? "scam" : "suspicious";
    if (signals.length && score < 25) score = 25;
    const scamType = pickType(signals, verdict);
    const officialOnly = links.length > 0 && links.every((l) => l.official);
    const tricks = norm.tricks.filter((t) => t.kind !== "homoglyph" || t.original);
    return {
      verdict, score, scamType, signals: sorted,
      links: links.map((l) => ({ host: l.host, official: l.official, flags: l.flags, root: l.root || null, subLabels: l.subLabels || [], spoofBrand: l.spoofBrand || null })),
      officialLinksOnly: officialOnly,
      advice: adviceFor(verdict, scamType, signals),
      anatomy: { revealed: tricks.length > 0 && verdict !== "safe", tricks, decoded: text !== original ? text : null },
      hybrid,
      engine: "rules-v2",
    };
  }

  const ADVICE_LOCAL = [["No common scam signs found.", "ಸಾಮಾನ್ಯ ವಂಚನೆ ಸಂಕೇತಗಳು ಕಂಡುಬಂದಿಲ್ಲ. ಆದರೂ OTP / PIN ಯಾರಿಗೂ ಹೇಳಬೇಡಿ, ಲಿಂಕ್ ಬದಲು ನೇರವಾಗಿ ಬ್ಯಾಂಕ್ ಆ್ಯಪ್ ತೆರೆಯಿರಿ.", "பொதுவான மோசடி அறிகுறிகள் இல்லை. இருந்தாலும் OTP / PIN யாரிடமும் சொல்லாதீர்கள், இணைப்புக்குப் பதில் வங்கி ஆப்பை நேரடியாகத் திறங்கள்."], ["Do NOT click the link", "ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ, ನಂಬರ್‌ಗೆ ಕರೆ ಮಾಡಬೇಡಿ, ಉತ್ತರಿಸಬೇಡಿ.", "இணைப்பைக் கிளிக் செய்யாதீர்கள், எண்ணை அழைக்காதீர்கள், பதில் அனுப்பாதீர்கள்."], ["Never share OTP, UPI PIN, CVV or passwords", "OTP, UPI PIN, CVV ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್ ಯಾರಿಗೂ ಹೇಳಬೇಡಿ.", "OTP, UPI PIN, CVV அல்லது கடவுச்சொல்லை யாரிடமும் சொல்லாதீர்கள்."], ["Hang up. Police/CBI never do", "ಕರೆ ಕಡಿತಗೊಳಿಸಿ. ಪೊಲೀಸ್/CBI ವೀಡಿಯೊ ಕರೆಯಲ್ಲಿ 'ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್' ಮಾಡುವುದಿಲ್ಲ. ಕುಟುಂಬದವರೊಂದಿಗೆ ಮಾತನಾಡಿ, ನಂತರ 1930 ಗೆ ಕರೆ ಮಾಡಿ.", "அழைப்பைத் துண்டியுங்கள். காவல்துறை/CBI வீடியோ அழைப்பில் 'டிஜிட்டல் கைது' செய்யாது. குடும்பத்தினரிடம் பேசுங்கள், பிறகு 1930 அழையுங்கள்."], ["Check directly: open your bank", "ನೇರವಾಗಿ ಪರಿಶೀಲಿಸಿ: ಬ್ಯಾಂಕ್ / ವಿದ್ಯುತ್ ಮಂಡಳಿಯ ಅಧಿಕೃತ ಆ್ಯಪ್ ಅಥವಾ ವೆಬ್‌ಸೈಟ್ ತೆರೆಯಿರಿ, ಅಥವಾ ಶಾಖೆಗೆ ಭೇಟಿ ನೀಡಿ.", "நேரடியாகச் சரிபாருங்கள்: வங்கி / மின் வாரியத்தின் அதிகாரப்பூர்வ ஆப் அல்லது இணையதளத்தைத் திறங்கள், அல்லது கிளைக்குச் செல்லுங்கள்."], ["Decline any UPI collect request", "ನೀವು ಆರಂಭಿಸದ UPI ಕಲೆಕ್ಟ್ ರಿಕ್ವೆಸ್ಟ್ ತಿರಸ್ಕರಿಸಿ. ಹಣ ಪಡೆಯಲು PIN ಬೇಕಿಲ್ಲ.", "நீங்கள் தொடங்காத UPI கலெக்ட் கோரிக்கையை நிராகரியுங்கள். பணம் பெற PIN தேவையில்லை."], ["Don't install the app.", "ಆ್ಯಪ್ ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಬೇಡಿ. ಈಗಾಗಲೇ ಮಾಡಿದ್ದರೆ: ಮೊಬೈಲ್ ಡೇಟಾ ಆಫ್ ಮಾಡಿ, ಆ್ಯಪ್ ತೆಗೆದುಹಾಕಿ, ಬ್ಯಾಂಕ್‌ಗೆ ಕರೆ ಮಾಡಿ.", "ஆப்பை நிறுவாதீர்கள். ஏற்கனவே நிறுவியிருந்தால்: மொபைல் டேட்டாவை அணையுங்கள், ஆப்பை நீக்குங்கள், வங்கியை அழையுங்கள்."], ["Report the number/message on Sanchar Saathi", "ನಂಬರ್/ಸಂದೇಶವನ್ನು ಸಂಚಾರ್ ಸಾಥಿ → ಚಕ್ಷು (sancharsaathi.gov.in) ನಲ್ಲಿ ವರದಿ ಮಾಡಿ.", "எண்/செய்தியை சஞ்சார் சாத்தி → சக்ஷு (sancharsaathi.gov.in) இல் புகாரளியுங்கள்."], ["Lost money? Call 1930 immediately", "ಹಣ ಕಳೆದುಕೊಂಡಿರಾ? ತಕ್ಷಣ 1930 ಗೆ ಕರೆ ಮಾಡಿ (ಮೊದಲ ಗಂಟೆಗಳು ಮುಖ್ಯ) ಅಥವಾ cybercrime.gov.in ನಲ್ಲಿ ದೂರು ನೀಡಿ.", "பணம் இழந்தீர்களா? உடனே 1930 அழையுங்கள் (முதல் சில மணி நேரம் முக்கியம்) அல்லது cybercrime.gov.in இல் புகார் செய்யுங்கள்."], ["OTP / verification-code scam.", "ಇದು OTP / ಪರಿಶೀಲನಾ ಕೋಡ್ ವಂಚನೆ. ಕೋಡ್ ಯಾರಿಗೂ ಓದಿ ಹೇಳಬೇಡಿ, ಫಾರ್ವರ್ಡ್ ಮಾಡಬೇಡಿ — ಬ್ಯಾಂಕ್ ಎಂದು ಹೇಳಿದರೂ.", "இது OTP / சரிபார்ப்பு குறியீடு மோசடி. குறியீட்டை யாரிடமும் படிக்கவோ அனுப்பவோ வேண்டாம் — வங்கி என்று சொன்னாலும்."], ["Family 'new number' scam.", "ಕುಟುಂಬದ 'ಹೊಸ ನಂಬರ್' ವಂಚನೆ. ಫೋನ್‌ನಲ್ಲಿ ಈಗಾಗಲೇ ಉಳಿಸಿರುವ ನಂಬರ್‌ಗೆ ಕರೆ ಮಾಡಿ. ಹೊಸ ನಂಬರ್‌ಗೆ ಹಣ ಕಳುಹಿಸಬೇಡಿ.", "குடும்ப 'புதிய எண்' மோசடி. போனில் ஏற்கனவே சேமித்த எண்ணுக்கு அழையுங்கள். புதிய எண்ணுக்கு பணம் அனுப்பாதீர்கள்."], ["FASTag, toll and challan payments", "FASTag / ಟೋಲ್ / ಚಲನ್ ಪಾವತಿ ಕೇವಲ ಅಧಿಕೃತ ಬ್ಯಾಂಕ್ ಆ್ಯಪ್ ಅಥವಾ NHAI ಆ್ಯಪ್‌ನಲ್ಲಿ. SMS ಲಿಂಕ್ ವಂಚನೆ.", "FASTag / டோல் / சலான் கட்டணம் அதிகாரப்பூர்வ வங்கி ஆப் அல்லது NHAI ஆப்பில் மட்டும். SMS இணைப்பு மோசடி."], ["You did not win a prize.", "ನೀವು ಬಹುಮಾನ ಗೆದ್ದಿಲ್ಲ. 'ಪ್ರೊಸೆಸಿಂಗ್ ಶುಲ್ಕ' ಕಟ್ಟಬೇಡಿ.", "நீங்கள் பரிசு வெல்லவில்லை. 'செயலாக்க கட்டணம்' செலுத்தாதீர்கள்."], ["Real employers do not ask", "ನಿಜವಾದ ಉದ್ಯೋಗದಾತರು ಠೇವಣಿ ಅಥವಾ ಪ್ರಿಪೇಯ್ಡ್ ಟಾಸ್ಕ್ ಶುಲ್ಕ ಕೇಳುವುದಿಲ್ಲ.", "உண்மையான முதலாளிகள் டெபாசிட் அல்லது ப்ரீபெய்ட் டாஸ்க் கட்டணம் கேட்க மாட்டார்கள்."], ["No real investment can guarantee", "ಯಾವ ನಿಜವಾದ ಹೂಡಿಕೆಯೂ ಇಷ್ಟು ಹೆಚ್ಚು ಲಾಭಕ್ಕೆ ಖಾತರಿ ನೀಡುವುದಿಲ್ಲ. ಹಣ ಕಳುಹಿಸಬೇಡಿ.", "எந்த உண்மையான முதலீடும் இவ்வளவு அதிக லாபத்துக்கு உத்தரவாதம் தராது. பணம் அனுப்பாதீர்கள்."], ["A refund or 'sent by mistake' story", "ರೀಫಂಡ್ / 'ತಪ್ಪಾಗಿ ಕಳುಹಿಸಿದೆ' ಕಥೆಗೆ ಕಲೆಕ್ಟ್ ರಿಕ್ವೆಸ್ಟ್ ಒಪ್ಪಬೇಡಿ, ಹಣ ವಾಪಸ್ ಕಳುಹಿಸಬೇಡಿ.", "ரீஃபண்ட் / 'தவறுதலாக அனுப்பினேன்' கதைக்கு கலெக்ட் கோரிக்கையை ஒப்புக்கொள்ளாதீர்கள், பணம் திருப்பி அனுப்பாதீர்கள்."]];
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
    if (type === "otp" || ids.has("otp_ask")) push("OTP / verification-code scam. Never read out, forward or type a code — even if they say they are from your bank or the police.", "OTP / वेरिफिकेशन कोड की ठगी। कोड कभी पढ़कर न बताएं, फॉरवर्ड न करें — भले ही वे बैंक या पुलिस होने का दावा करें।");
    if (type === "family" || ids.has("family_impersonation")) push("Family 'new number' scam. Call your relative on the number already saved in your phone. Do not send money to a new number.", "परिवार का 'नया नंबर' ठगी। रिश्तेदार को फ़ोन में सेव पुराने नंबर पर कॉल करें। नए नंबर पर पैसे न भेजें।");
    if (type === "fastag") push("FASTag, toll and challan payments happen only inside your bank app or the official NHAI app. A link in an SMS is a scam.", "FASTag, टोल और चालान का भुगतान सिर्फ़ बैंक ऐप या आधिकारिक NHAI ऐप में होता है। SMS का लिंक ठगी है।");
    if (type === "digital_arrest") push("Hang up. Police/CBI never do 'digital arrest' on video call. Talk to family, then call 1930.", "कॉल काटें। पुलिस/CBI वीडियो कॉल पर 'डिजिटल अरेस्ट' नहीं करती। परिवार से बात करें, फिर 1930 पर कॉल करें।");
    if (type === "kyc" || type === "electricity") push("Check directly: open your bank / electricity board's official app or website, or visit the branch.", "सीधे जाँचें: बैंक / बिजली विभाग का आधिकारिक ऐप या वेबसाइट खोलें, या शाखा जाएँ।");
    if (type === "lottery") push("You did not win a prize. Never pay a processing fee to claim a lottery, KBC or lucky draw.", "आपने कोई इनाम नहीं जीता। लॉटरी, KBC या लकी ड्रॉ के लिए प्रोसेसिंग फीस कभी न भरें।");
    if (type === "job") push("Real employers do not ask you to pay a deposit or a prepaid task fee to start work.", "असली नियोक्ता काम शुरू करने के लिए डिपॉज़िट या प्रीपेड टास्क फीस नहीं माँगते।");
    if (type === "investment") push("No real investment can guarantee high returns. Do not send money or join a trading group from this message.", "कोई असली निवेश इतना ज़्यादा रिटर्न गारंटी नहीं देता। इस संदेश से पैसे न भेजें और ट्रेडिंग ग्रुप में न जुड़ें।");
    if (type === "refund") push("A refund or 'sent by mistake' story is a trick. Do not approve a collect request or send money back.", "रिफंड या 'गलती से भेजा' कहानी एक चाल है। कलेक्ट रिक्वेस्ट मंजूर न करें और पैसे वापस न भेजें।");
    if (type === "upi" || ids.has("upi_collect") || ids.has("upi_id_pay")) push("Decline any UPI collect request you didn't start. Receiving money never needs your PIN.", "जो UPI कलेक्ट रिक्वेस्ट आपने शुरू नहीं की, उसे अस्वीकार करें। पैसे पाने में PIN नहीं लगता।");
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
  const TYPE_EN = { kyc: "KYC / PAN / bank account block", electricity: "Electricity disconnection", parcel: "Parcel / customs", upi: "UPI collect / QR", lottery: "Lottery / prize", job: "Job / task scam", refund: "Fake refund", digital_arrest: "Digital arrest / impersonation of police", investment: "Investment / trading", loan: "Instant loan app", phishing_link: "Phishing link", apk: "Fake app / APK", otp: "OTP / bank impersonation", fastag: "FASTag / toll / challan", family: "Family new-number impersonation", other: "Other online fraud" };
  function complaintSummary(input, result, opts) {
    const o = opts || {};
    const text = String(input || "").slice(0, 1500);
    const r = result || analyze(text);
    const ids = extractIds(text);
    const phones = ids.filter((x) => x.kind === "phone").map((x) => "+91 " + x.value);
    const upis = ids.filter((x) => x.kind === "upi").map((x) => x.value);
    const links = (r.links || []).filter((l) => !l.official).map((l) => l.host);
    const when = (o.now || new Date()).toLocaleString("en-IN", { timeZone: "Asia/Kolkata", dateStyle: "medium", timeStyle: "short" }) + " IST";
    const lines = [
      "CYBER FRAUD COMPLAINT SUMMARY (prepared with ScamShield)",
      "Date/time noted: " + when,
      "Received via: " + (o.channel || "SMS / WhatsApp / call"),
      "Suspected fraud type: " + (TYPE_EN[r.scamType] || TYPE_EN.other),
      "Suspect phone number(s): " + (phones.join(", ") || "-"),
      "Suspect UPI ID(s): " + (upis.join(", ") || "-"),
      "Suspicious link(s): " + (links.join(", ") || "-"),
      "Money lost: " + (o.amount ? "Rs " + o.amount : "No / not yet (edit if you lost money: amount, date, bank, UTR/transaction ID)"),
      "Warning signs found: " + (r.signals.slice(0, 5).map((s) => s.en.split(/\.\s/)[0]).join("; ") || "-"),
      "ScamShield risk score: " + r.score + "/100 (" + (r.verdict || "") + ")",
      "",
      "What to tell 1930 (National Cyber Crime Helpline):",
      "1. I received a suspected " + (TYPE_EN[r.scamType] || TYPE_EN.other) + " message.",
      "2. Suspect phone: " + (phones.join(", ") || "not shown") + ". Suspect UPI: " + (upis.join(", ") || "not shown") + ".",
      "3. Link: " + (links.join(", ") || "not shown") + ".",
      "4. Money lost: " + (o.amount ? "Rs " + o.amount : "not yet / edit the amount, date, bank and UTR."),
      "5. Then file the same facts at https://cybercrime.gov.in (keep this summary).",
      "",
      "Message received (exact text):",
      '"' + text + '"',
    ];
    return lines.join("\n");
  }

  const SCAM_TYPES = ["kyc", "electricity", "parcel", "upi", "lottery", "job", "refund", "digital_arrest", "investment", "loan", "phishing_link", "apk", "otp", "fastag", "family", "other"];
  const api = { analyze, analyzeLinks, extractIds, normalizeId, maskId, complaintSummary, normalizeText, SCAM_TYPES, RULES };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.Detector = api;
})(typeof window !== "undefined" ? window : globalThis);
