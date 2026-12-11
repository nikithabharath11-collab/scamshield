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
      id: "digital_arrest", type: "digital_arrest", weight: 76,
      re: [/digital\s*arrest/i,
           /\b(cbi|ncb|narcotics|enforcement directorate|customs officer|cyber cell|crime branch)\b.{0,80}(officer|calling|arrest|case|warrant|money|video|parcel|drugs|accused|seize)/i,
           /(money\s*laundering|arrest\s*warrant|fir\s*(is\s*)?(registered|filed|lodged)|case\s*(is\s*)?registered\s*against)/i,
           /(video\s*call|skype|teams).{0,50}(police|cbi|officer|court|judge|customs|stay\s*on)/i,
           /(trai|dot|telecom).{0,50}(block|disconnect|suspend|deactivat)/i,
           /(safe\s*account|verification\s*account|custody\s*account).{0,40}(transfer|send|move|deposit|pay)/i,
           /(fedex|dhl|bluedart|customs).{0,70}(arrest|drugs|narcotics|money\s*laundering|accused|case\s*registered)/i,
           /(video\s*call).{0,40}(mat\s*kaat|mat\s*kat|pe\s*raho|pe\s*bano)/i,
           /डिजिटल\s*अरेस्ट|गिरफ्तार|मनी\s*लॉन्ड्रिंग/],
      en: "Pretends to be police / CBI / TRAI. Real agencies never 'arrest' or question you on a video call or ask for money.",
      hi: "पुलिस / CBI / TRAI बनकर डराना। असली एजेंसियाँ वीडियो कॉल पर 'गिरफ्तार' नहीं करतीं, न पैसे माँगती हैं।",
    },
    {
      id: "kyc_block", type: "kyc", weight: 35,
      re: [/\b(kyc|pan|aadhaar|aadhar|e-?kyc)\b.{0,50}(update|expire|expired|expiring|block|blocked|suspend|suspended|deactivat|verif|pending|link)/i,
           /(account|a\/c|yono|netbanking|sim).{0,40}(will\s*be\s*)?(blocked|suspended|deactivated|closed|frozen)/i,
           /(update|verify|complete).{0,24}\b(kyc|pan|aadhaar|aadhar)\b/i,
           /kyc.{0,40}(band\s*ho|block\s*ho|khatam|update\s*kar|karwa|ho\s*jayega|ho\s*gaya)/i,
           /(account|khata|a\/c).{0,30}(block|band)\s*ho\s*(gaya|gayi|jayega|jayegi)/i,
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
      id: "fastag", type: "fastag", weight: 64,
      re: [/(fast\s*tag|fastag).{0,80}(deactivat|block|suspend|blacklist|expir|recharge|penalty|fine|unpaid|low\s*balance)/i,
           /(deactivat|block|suspend|penalty|fine|unpaid).{0,60}(fast\s*tag|fastag)/i,
           /(e-?\s*challan|traffic\s*challan|toll\s*(tax|plaza|fee)?).{0,80}(unpaid|pending|penalty|fine|pay\s*now|deactivat|fast\s*tag|fastag)/i,
           /(recharge|pay|clear).{0,30}(fast\s*tag|fastag|challan|toll).{0,40}(penalty|fine|avoid|immediately|urgent|link)/i,
           /(penalty|fine).{0,40}(fast\s*tag|fastag|toll|challan|vehicle)/i],
      en: "FASTag, toll or challan penalty threat. NHAI and traffic police do not collect fines through an SMS link or a short URL.",
      hi: "FASTag, टोल या चालान जुर्माने की धमकी। NHAI और ट्रैफिक पुलिस SMS लिंक या छोटे URL से जुर्माना नहीं वसूलते।",
    },
    {
      id: "parcel_customs", type: "parcel", weight: 35,
      re: [/(parcel|courier|package|shipment|consignment|india\s*post|speed\s*post|fedex|dhl|bluedart).{0,80}(held|on\s*hold|pending|undeliver|incomplete\s*address|update\s*(your\s*)?address|customs|duty|fee|seized|illegal|drugs|redeliver|clearance)/i,
           /(customs|fedex|dhl).{0,60}(parcel|package|duty|fee|held|seized|contraband)/i,
           /(पार्सल|कूरियर).{0,40}(रुका|रोका|कस्टम|पता)/],
      en: "Fake parcel / customs alert (India Post, FedEx, DHL) asking you to pay a fee or 'update address' through a link. Couriers do not collect clearance fees on a personal UPI ID.",
      hi: "नकली पार्सल / कस्टम संदेश (India Post, FedEx, DHL) — लिंक या निजी UPI से 'फीस' या 'पता अपडेट'। कूरियर ऐसे फीस नहीं लेता।",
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
      id: "job_task", type: "job", weight: 68,
      re: [/(work\s*from\s*home|part[\s-]*time\s*(job|work)|ghar\s*(baithe|baith\s*ke)).{0,50}(earn|kamao|kamai|income|salary|₹|rs\.?\s*\d|daily|roz)/i,
           /(earn|kamao|income|salary).{0,20}(rs\.?|₹|inr)?\s*\d[\d,]*.{0,24}(day|daily|per\s*day|a\s*day|week|hour|roz)/i,
           /(like|subscribe).{0,30}(youtube|videos|posts).{0,40}(earn|pay|₹|rs|income|paise|bonus)|rate\s*(hotels|products|movies).{0,30}(earn|pay|₹|rs)|google\s*reviews?.{0,24}(earn|pay)|telegram.{0,30}(task|job)|prepaid\s*task|per\s*task/i,
           /(ghar\s*baithe|ghar\s*baith\s*ke).{0,30}(paise|kamao|kamai|earn)/i,
           /(घर\s*बैठे|पार्ट\s*टाइम).{0,30}(कमाएं|कमाई|नौकरी)/],
      en: "Easy-money job / 'task' offer (like videos, rate hotels). These end with you paying a 'deposit' you never get back.",
      hi: "आसान कमाई वाली नौकरी / 'टास्क' (वीडियो लाइक, होटल रेटिंग)। अंत में 'डिपॉज़िट' माँगा जाता है जो वापस नहीं मिलता।",
    },
    {
      id: "refund", type: "refund", weight: 25,
      re: [/(refund|reversal|excess\s*(amount|payment)|wrong(ly)?\s*(sent|transferred|credited)|by\s*mistake|income\s*tax\s*refund|cashback\s*of)/i,
           /galti\s*se.{0,40}(bhej|paise|transfer)/i, /paise\s*wapas\s*(karo|bhejo|kar\s*do)/i,
           /(रिफंड|गलती\s*से\s*(भेज|ट्रांसफर))/],
      en: "Fake refund / 'sent by mistake' story to make you send money back or share details.",
      hi: "नकली रिफंड / 'गलती से भेजा' कहानी — ताकि आप पैसे लौटाएँ या जानकारी दें।",
    },
    {
      id: "investment", type: "investment", weight: 76,
      re: [/guaranteed\s+.{0,24}(returns?|profit|income|munafa)/i, /guaranteed\s*\d+\s*%/i,
           /\b\d{2,}\s*%\s*(returns?|profit|per\s*(?:day|month|week)|daily|monthly|weekly)/i,
           /double\s+(your\s+)?(money|paise|investment|capital)/i, /(पैसा\s*डबल|गारंटीड\s*रिटर्न)/],
      en: "Unrealistic investment promise (guaranteed or very high returns). Genuine investments never promise a fixed profit.",
      hi: "अवास्तविक निवेश वादा (गारंटीड या बहुत ज़्यादा रिटर्न)। असली निवेश पक्का मुनाफा नहीं बताता।",
    },
    {
      id: "investment_pitch", type: "investment", weight: 45,
      re: [/stock\s*(market\s*)?tips|ipo\s*allot|trading\s*(group|app|platform)|forex\s*(group|signal|tips?)|crypto\s*(group|signal|invest|double)/i],
      en: "Trading-tips or crypto group promising easy profits. These groups exist to take a deposit.",
      hi: "ट्रेडिंग टिप्स या क्रिप्टो ग्रुप जो आसान मुनाफा बताता है। ऐसे ग्रुप डिपॉज़िट लेने के लिए होते हैं।",
      kn: "ಟ್ರೇಡಿಂಗ್ ಟಿಪ್ಸ್ ಅಥವಾ ಕ್ರಿಪ್ಟೋ ಗುಂಪು — ಸುಲಭ ಲಾಭದ ಭರವಸೆ. ಇವು ಠೇವಣಿ ಪಡೆಯಲು ಇರುತ್ತವೆ.",
      ta: "டிரேடிங் டிப்ஸ் அல்லது கிரிப்டோ குழு — எளிய லாப வாக்குறுதி. இவை டெபாசிட் வாங்கவே இருக்கின்றன.",
    },
    {
      id: "loan", type: "loan", weight: 25,
      re: [/(instant\s*loan|pre[\s-]*approved\s*loan|loan\s*(approved|sanctioned)).{0,60}(no\s*documents?|without\s*(documents?|cibil)|processing\s*fee|click|download)/i, /(बिना\s*दस्तावेज़?).{0,20}लोन/],
      en: "Instant loan with 'no documents' — often a fake app that steals your contacts and photos.",
      hi: "'बिना दस्तावेज़' तुरंत लोन — अक्सर नकली ऐप जो आपके कॉन्टैक्ट और फोटो चुरा लेता है।",
    },
    {
      id: "otp_ask", type: "otp", weight: 90,
      re: [/(share|send|tell|forward|provide|give|read\s*out|batao|bataye|bataiye|bhejo|bhejiye|bhej\s*do|btao|bata\s*do).{0,35}\b(otp|one[\s-]*time\s*(password|pin|code)|verification\s*code|upi\s*pin|atm\s*pin|cvv|m-?pin|(6|six)[\s-]*digit\s*(code|otp|pin|number))\b/i,
           /\b(otp|upi\s*pin|cvv|m-?pin|verification\s*code|(6|six)[\s-]*digit\s*(code|otp|pin|number))\b.{0,50}(share|send|tell|forward|batao|bataye|bhejo|bhejiye|bhej\s*do|btao|what\s*is\s*the\s*code)/i,
           /(tell|send|share|forward|give|read)\s+(me\s+)?(the\s+)?(otp|code\s*(you|u|that|i)\s*(just\s*)?(receive|received|got|sent)|verification\s*code)/i,
           /((6|six)[\s-]*digit\s*(code|otp|pin|number)).{0,60}(forward|share|send|tell|bhej|batao|btao)/i,
           /(forward|bhej\s*do|send|share).{0,24}(it|that|this|the\s*code).{0,40}((6|six)[\s-]*digit|otp|verification)/i,
           /otp\s*(btao|batao|bata\s*do|bhejo|bhej\s*do|de\s*do|forward\s*karo|share\s*karo)/i,
           /(btao|batao|bataiye|bataye|bhejo|bhej\s*do|forward\s*karo)\s*(otp|pin|code)\b/i,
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
    fastag: { re: [/ಫಾಸ್ಟ್‌?ಟ್ಯಾಗ್|ಫಾಸ್ಟ್ಯಾಗ್|ಚಲನ್|ಟೋಲ್/, /ஃபாஸ்ட்\s*டேக்|சாலன்|டோல்/],
      kn: "FASTag / ಟೋಲ್ / ಚಲನ್ ದಂಡದ ಬೆದರಿಕೆ. NHAI ಮತ್ತು ಟ್ರಾಫಿಕ್ ಪೊಲೀಸ್ SMS ಲಿಂಕ್‌ನಿಂದ ದಂಡ ವಸೂಲಿ ಮಾಡುವುದಿಲ್ಲ.",
      ta: "FASTag / டோல் / சாலன் அபராத மிரட்டல். NHAI மற்றும் போக்குவரத்து காவல்துறை SMS இணைப்பில் அபராதம் வசூலிக்காது." },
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

  function hostOf(u) {
    let s = u.replace(/^[("'[]+/, "").replace(/[)"'.,!?\]]+$/, "");
    if (!/^https?:\/\//i.test(s)) s = "http://" + s;
    try { return { url: s, host: new URL(s).hostname.toLowerCase(), https: /^https:/i.test(u) }; } catch { return null; }
  }
  const endsWithDomain = (host, d) => host === d || host.endsWith("." + d);
  const MULTI_SUFFIX = new Set(["co.in", "com.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in", "ac.in", "edu.in", "res.in", "gov.in", "nic.in", "bank.in"]);
  function rootDomain(host) {
    const p = String(host || "").split(".");
    const last2 = p.slice(-2).join(".");
    if (MULTI_SUFFIX.has(last2) && p.length >= 3) return p.slice(-3).join(".");
    return p.length >= 2 ? last2 : host;
  }
  // Longest label first so "onlinesbi" wins over "sbi".
  const BRAND_LABELS = [["onlinesbi", "sbi"], ["yonosbi", "sbi"], ["hdfcbank", "hdfc"], ["icicibank", "icici"], ["axisbank", "axis"], ["phonepe", "phonepe"], ["bluedart", "bluedart"], ["indiapost", "indiapost"], ["flipkart", "flipkart"], ["paytm", "paytm"], ["amazon", "amazon"], ["airtel", "airtel"], ["kotak", "kotak"], ["irctc", "irctc"], ["bescom", "bescom"], ["phonepe", "phonepe"], ["uidai", "uidai"], ["epfo", "epfo"], ["npci", "npci"], ["fedex", "fedex"], ["hdfc", "hdfc"], ["icici", "icici"], ["axis", "axis"], ["gpay", "gpay"], ["yono", "sbi"], ["sbi", "sbi"], ["jio", "jio"], ["dhl", "dhl"], ["upi", "upi"]];
  function brandInLabels(labels) {
    for (const label of labels) {
      const n = String(label || "").toLowerCase();
      for (const [needle, brand] of BRAND_LABELS) {
        if (n === needle || n.startsWith(needle) || n.endsWith(needle)) return brand;
      }
    }
    return null;
  }

  function analyzeLinks(text) {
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
      const root = rootDomain(h.host);
      let spoofedBrand = null;
      if (!official) {
        const left = h.host === root ? [] : h.host.slice(0, -(root.length + 1)).split(/[.-]/).filter(Boolean);
        spoofedBrand = brandInLabels(left);
        if (spoofedBrand) flags.push("spoofed:" + spoofedBrand);
        else {
          const flat = h.host.replace(/[-.]/g, "");
          const brand = Object.keys(OFFICIAL).find((b) => flat.includes(b));
          if (brand) flags.push("lookalike:" + brand);
        }
      }
      if (/\.apk(\b|$)/i.test(h.url)) flags.push("apk");
      if (!official && (h.host.match(/-/g) || []).length >= 2) flags.push("many_hyphens");
      found.push({ text: raw, index: m.index, host: h.host, official, flags, root, spoofedBrand });
    }
    return found;
  }

  const LINK_SIGNALS = {
    shortener: { w: 20, en: "Uses a short link that hides the real website.", hi: "छोटा लिंक इस्तेमाल करता है जो असली वेबसाइट छिपाता है।", kn: "ಹಿಂದಿನ ನಿಜವಾದ ವೆಬ್‌ಸೈಟ್ ಮರೆಮಾಡುವ ಶಾರ್ಟ್ ಲಿಂಕ್.", ta: "உண்மையான இணையதளத்தை மறைக்கும் சுருக்கு இணைப்பு." },
    ip: { w: 30, en: "Link is a raw IP address, not a real website name.", hi: "लिंक वेबसाइट नाम नहीं, सीधा IP पता है।", kn: "ಲಿಂಕ್ ವೆಬ್‌ಸೈಟ್ ಹೆಸರಲ್ಲ, ನೇರ IP ವಿಳಾಸ.", ta: "இணைப்பு இணையதளப் பெயர் அல்ல, நேரடி IP முகவரி." },
    punycode: { w: 30, en: "Link uses look-alike characters to imitate a real site.", hi: "लिंक असली साइट जैसे दिखने वाले अक्षरों का उपयोग करता है।", kn: "ನಿಜವಾದ ಸೈಟ್‌ನಂತೆ ಕಾಣುವ ಅಕ್ಷರಗಳನ್ನು ಬಳಸುತ್ತದೆ.", ta: "உண்மையான தளம் போல் தோன்றும் எழுத்துகளைப் பயன்படுத்துகிறது." },
    risky_tld: { w: 20, en: "Website ending (.xyz, .top, .click…) is commonly used by scam sites.", hi: "वेबसाइट का अंत (.xyz, .top, .click…) अक्सर ठगी साइटों में होता है।", kn: "(.xyz, .top, .click…) ಎಂದು ಕೊನೆಗೊಳ್ಳುವ ವೆಬ್‌ಸೈಟ್‌ಗಳು ಹೆಚ್ಚಾಗಿ ವಂಚನೆ ಸೈಟ್‌ಗಳು.", ta: "(.xyz, .top, .click…) என முடியும் இணையதளங்கள் பெரும்பாலும் மோசடி தளங்கள்." },
    lookalike: { w: 35, en: "Fake look-alike of a real brand's website", hi: "असली ब्रांड की वेबसाइट की नकल", kn: "ನಿಜವಾದ ಬ್ರ್ಯಾಂಡ್ ವೆಬ್‌ಸೈಟ್‌ನ ನಕಲು", ta: "உண்மையான பிராண்ட் இணையதளத்தின் போலி" },
    spoofed: { w: 78, en: "A bank or UPI brand appears only in the subdomain. The real, untrusted website is the root domain", hi: "बैंक या UPI का नाम सिर्फ़ सबडोमेन में है। असली अविश्वसनीय साइट रूट डोमेन है", kn: "ಬ್ಯಾಂಕ್ / UPI ಹೆಸರು ಕೇವಲ ಸಬ್‌ಡೊಮೇನ್‌ನಲ್ಲಿದೆ. ನಿಜವಾದ ಅವಿಶ್ವಾಸಾರ್ಹ ಸೈಟ್ ರೂಟ್ ಡೊಮೇನ್.", ta: "வங்கி / UPI பெயர் துணை டொமைனில் மட்டும் உள்ளது. உண்மையான நம்பகமற்ற தளம் ரூட் டொமைன்." },
    apk: { w: 45, en: "Link downloads an Android app (.apk) from outside the Play Store.", hi: "लिंक Play Store के बाहर से Android ऐप (.apk) डाउनलोड करता है।", kn: "ಲಿಂಕ್ Play Store ಹೊರಗಿನಿಂದ Android ಆ್ಯಪ್ (.apk) ಡೌನ್‌ಲೋಡ್ ಮಾಡುತ್ತದೆ.", ta: "இணைப்பு Play Store-க்கு வெளியே Android ஆப் (.apk) பதிவிறக்குகிறது." },
    many_hyphens: { w: 10, en: "Odd website name with many hyphens.", hi: "कई हाइफ़न वाला अजीब वेबसाइट नाम।", kn: "ಹಲವು ಹೈಫನ್‌ಗಳಿರುವ ವಿಚಿತ್ರ ವೆಬ್‌ಸೈಟ್ ಹೆಸರು.", ta: "பல ஹைஃபன்கள் கொண்ட வித்தியாசமான இணையதளப் பெயர்." },
  };

  const UPI_ID_RE = /\b[a-z0-9._-]{2,}@(?:ok)?(?:ybl|upi|paytm|ibl|axl|sbi|icici|hdfcbank|apl|kotak|axisbank|oksbi|okaxis|okhdfcbank|okicici|freecharge|airtel|jio|waicici|yesbank|pthdfc|ptsbi|ptyes|ptaxis)\b/i;
  const LEET = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t" };

  function deLeetSegment(seg, tricks) {
    return seg.replace(/\b[A-Za-z][A-Za-z0-9]{0,24}\b/g, (tok) => {
      if (!/[A-Za-z]/.test(tok) || !/[013457]/.test(tok)) return tok;
      const decoded = tok.replace(/([A-Za-z])([013457])(?=[A-Za-z])/g, (x, a, d) => a + LEET[d]);
      if (decoded !== tok) tricks.push({ kind: "leet", original: tok, decoded });
      return decoded;
    });
  }
  function deLeetOutsideUrls(text, tricks) {
    const url = /\b((?:https?:\/\/|www\.)[^\s<>"']+|(?:[a-z0-9-]+\.)+[a-z]{2,24}(?:\/[^\s<>"']*)?)/gi;
    let out = "", last = 0;
    for (const m of text.matchAll(url)) {
      out += deLeetSegment(text.slice(last, m.index), tricks);
      out += m[0];
      last = m.index + m[0].length;
    }
    return out + deLeetSegment(text.slice(last), tricks);
  }
  function normalizeText(raw) {
    const tricks = [];
    let text = String(raw);
    if (/[\u200B-\u200D\uFEFF\u2060\u180E]/.test(text)) {
      tricks.push({ kind: "zero_width", original: "invisible characters", decoded: "" });
      text = text.replace(/[\u200B-\u200D\uFEFF\u2060\u180E]/g, "");
    }
    text = text.replace(/h\s*t\s*t\s*p\s*s?\s*:\s*\/\s*\//gi, (m) => {
      const letters = m.replace(/[^a-z]/gi, "").toLowerCase();
      const decoded = letters.startsWith("https") ? "https://" : "http://";
      if (/\s/.test(m) || m.toLowerCase() !== decoded) tricks.push({ kind: "spaced_url", original: m, decoded });
      return decoded;
    });
    text = text.replace(/(^|[^A-Za-z])((?:[A-Za-z]\s+){2,}[A-Za-z])(?![A-Za-z])/g, (m, pre, seq) => {
      const decoded = seq.replace(/\s+/g, "");
      if (decoded.length >= 3 && /\s/.test(seq)) tricks.push({ kind: "spaced_letters", original: seq.trim(), decoded });
      return pre + decoded;
    });
    text = text.replace(/\b(?:[A-Za-z]\.){2,}[A-Za-z]\b/g, (m) => {
      const decoded = m.replace(/\./g, "");
      if (decoded !== m) tricks.push({ kind: "dotted", original: m, decoded });
      return decoded;
    });
    text = deLeetOutsideUrls(text, tricks);
    return { text, tricks };
  }

  function askIsNegated(rule, text, m) {
    if (rule.id === "investment") {
      const near = text.slice(Math.max(0, m.index - 16), m.index + Math.min(24, m[0].length));
      if (/\b(not|no|never|aren'?t|isn'?t)\s+guaranteed\b/i.test(near)) return true;
    }
    if (rule.id !== "otp_ask" && !rule.negate) return false;
    if (/\b(do\s*not|don'?t|never|please\s*do\s*not|kindly\s*do\s*not)\b/i.test(m[0])) return true;
    const before = text.slice(Math.max(0, m.index - 28), m.index);
    if (/\b(do\s*not|don'?t|never|not\s*to|mat|na\s*karein|na\s*kare|कभी\s*न|न\s*करें|मत)\b/i.test(before)) return true;
    if (rule.negate && rule.negate.test(before)) return true;
    return false;
  }

  function detectFamily(text) {
    const rel = /\b(papa|paa?pa|mumma|mummy|mom|maa|amma|daddy|dad|beta|bete|bhai|didi)\b/i.test(text);
    const neu = /(new\s*number|naya\s*n(?:u|o)mber|naya\s*number|ye\s*mera\s*naya|mera\s*naya\s*number|naya\s*number\s*hai)/i.test(text);
    const quiet = /(don'?t\s*call|do\s*not\s*call|call\s*mat|mat\s*call|phone\s*mat|kisi\s*ko\s*mat\s*bata|don't\s*tell|do\s*not\s*tell|mat\s*batana|mujhe\s*call\s*mat)/i.test(text);
    const money = /(send|transfer|bhej|bhejo|pay|de\s*do).{0,40}(₹|rs\.?|inr|rupee|upi|paise|money|account)|(?:₹|rs\.?\s*)[\d,]{3,}|\bupi\b|@ok/i.test(text);
    let weight = 0;
    if (neu && quiet && money) weight = 86;
    else if (rel && neu && money) weight = 82;
    else if (neu && quiet && rel) weight = 55;
    if (!weight) return null;
    const m = text.match(/new\s*number|naya\s*n(?:u|o)mber|naya\s*number|don'?t\s*call|call\s*mat|mat\s*call/i);
    return { weight, match: m ? m[0] : "new number", index: m ? m.index : 0 };
  }

  function dissectUpi(text) {
    const out = [], seen = new Set();
    for (const m of String(text || "").matchAll(/upi:\/\/pay\?[^\s<>"'`]+/gi)) {
      let u;
      try { u = new URL(m[0].replace(/&amp;/g, "&")); } catch { continue; }
      const pa = (u.searchParams.get("pa") || "").trim();
      const pn = (u.searchParams.get("pn") || "").replace(/\+/g, " ").trim();
      const am = (u.searchParams.get("am") || "").trim();
      const tn = (u.searchParams.get("tn") || "").replace(/\+/g, " ").trim();
      const cu = (u.searchParams.get("cu") || "").trim();
      const key = (pa + "|" + am + "|" + tn).toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      const flags = [];
      if (tn && /refund|cashback|reward|prize|kyc|fee|lottery|win|reversal/i.test(tn)) flags.push("suspicious_note");
      const amount = Number(am);
      if (am && Number.isFinite(amount) && amount >= 5000) flags.push("large_amount");
      const brand = pn.match(/sbi|hdfc|icici|axis|kotak|paytm|phonepe|amazon|flipkart|google\s*pay|trai|income\s*tax|\brbi\b/i);
      if (brand && pa) {
        const local = pa.split("@")[0].toLowerCase();
        const b = brand[0].toLowerCase().replace(/\s+/g, "");
        if (!(/^(sbi|hdfc|icici|paytm|amazon|irctc|npci|phonepe)/.test(local) || local.includes(b.replace("googlepay", "gpay")))) flags.push("brand_mismatch");
      }
      out.push({ pa, pn, am, tn, cu, flags, index: m.index, uri: m[0].slice(0, 200) });
    }
    return out.slice(0, 5);
  }

  function grayIntents(text) {
    const t = text.toLowerCase();
    const intents = [];
    if (/(otp|pin|cvv|password|kyc|aadhaar|pan\b)/.test(t)) intents.push("credentials");
    if (/(pay|upi|refund|fee|₹|rs\.?\s*\d|paise|transfer)/.test(t)) intents.push("payment");
    if (/(block|arrest|disconnect|penalty|suspend|warrant|police|cbi|customs)/.test(t)) intents.push("fear");
    if (/(bank|sbi|hdfc|icici|trai|papa|mummy|\bmom\b|customs|fedex|dhl)/.test(t)) intents.push("impersonation");
    if (/(don'?t call|do not call|new number|naya number|don'?t tell|mat batana)/.test(t)) intents.push("concealment");
    if (/(won|prize|lottery|guaranteed|cashback|\bearn\b|kbc)/.test(t)) intents.push("lure");
    return intents;
  }

  const TYPE_PRIORITY = ["digital_arrest", "family", "fastag", "kyc", "electricity", "parcel", "job", "investment", "lottery", "loan", "apk", "phishing_link", "otp", "upi", "refund", "other"];
  function pickType(signals, verdict) {
    const present = new Set(signals.map((s) => s.type).filter(Boolean));
    const ids = new Set(signals.map((s) => s.id));
    // A code-forwarding ask is OTP theft even if the sentence also says "refund", "prize" or "by mistake".
    // A concrete script (KYC, digital arrest, job…) still names the scam. UPI is the payment rail, not the story,
    // unless the trick itself is "enter PIN / scan QR to receive".
    if (ids.has("otp_ask")) {
      for (const p of ["digital_arrest", "family", "fastag", "kyc", "electricity", "parcel", "job", "investment", "loan", "apk"]) {
        if (present.has(p)) return p;
      }
      if (ids.has("upi_collect") && !/(forward|share|tell|bhej|batao|btao)/i.test(signals.find((s) => s.id === "otp_ask").match || "")) return "upi";
      return "otp";
    }
    for (const p of TYPE_PRIORITY) if (present.has(p)) return p;
    if (signals.some((s) => String(s.id).startsWith("link_"))) return "phishing_link";
    return verdict === "safe" ? null : "other";
  }

  function locateSpan(raw, normalized, match, start, tricks) {
    if (match == null || start == null || start < 0) return { span: null, shown: null };
    const full = String(match);
    if (raw === normalized) return { span: [start, start + full.length], shown: full };
    const direct = raw.indexOf(full);
    if (direct >= 0) return { span: [direct, direct + full.length], shown: full };
    const trick = (tricks || []).find((t) => t.original && t.decoded && full.toLowerCase().includes(String(t.decoded).toLowerCase()) && raw.includes(t.original));
    if (trick) {
      const at = raw.indexOf(trick.original);
      return { span: [at, at + trick.original.length], shown: trick.original };
    }
    return { span: null, shown: full };
  }

  // ---- Main -----------------------------------------------------------------
  function analyze(input) {
    const raw = String(input || "").slice(0, 4000);
    const norm = normalizeText(raw);
    const text = norm.text;
    const signals = [];
    const add = (id, type, weight, en, hi, match, start, kn, ta) => {
      const loc = locateSpan(raw, text, match, start, norm.tricks);
      signals.push({ id, type, weight, en, hi, kn: kn || en, ta: ta || en, match: loc.shown ? String(loc.shown).slice(0, 80) : null, span: loc.span });
    };

    for (const r of RULES) {
      let hit = false;
      for (const re of r.re) {
        const flags = re.flags.includes("g") ? re.flags : re.flags + "g";
        for (const m of text.matchAll(new RegExp(re.source, flags))) {
          if (askIsNegated(r, text, m)) continue;
          add(r.id, r.type, r.weight, r.en, r.hi, m[0], m.index, r.kn, r.ta);
          hit = true;
          break;
        }
        if (hit) break;
      }
    }

    if (signals.some((s) => s.id === "otp_ask")) {
      for (let i = signals.length - 1; i >= 0; i--) {
        if (signals[i].id === "refund" || signals[i].id === "lottery_prize") signals.splice(i, 1);
      }
    }

    const family = detectFamily(text);
    if (family) {
      add("family_impersonation", "family", family.weight,
        "Family impersonation: a 'new number', a request not to call, and urgent money or UPI. Call your relative on the number you already have before sending anything.",
        "परिवार बनने की ठगी: 'नया नंबर', कॉल न करने को कहना, और तुरंत पैसे या UPI। पैसे भेजने से पहले अपने रिश्तेदार को पुराने नंबर पर कॉल करें।",
        family.match, family.index,
        "ಕುಟುಂಬದ ವ್ಯಕ್ತಿಯಂತೆ ನಟನೆ: 'ಹೊಸ ನಂಬರ್', ಕರೆ ಮಾಡಬೇಡ ಎಂದು ಹೇಳುವುದು ಮತ್ತು ತುರ್ತು ಹಣ / UPI. ಹಣ ಕಳುಹಿಸುವ ಮೊದಲು ಹಳೆಯ ನಂಬರ್‌ಗೆ ಕರೆ ಮಾಡಿ.",
        "குடும்ப உறுப்பினர் போல நடிப்பு: 'புதிய எண்', கால் செய்யாதே, உடனடி பணம் / UPI. பணம் அனுப்பும் முன் பழைய எண்ணில் அழையுங்கள்.");
    }

    const links = analyzeLinks(text);
    if (raw !== text) {
      for (const l of links) {
        if (raw.includes(l.text)) l.index = raw.indexOf(l.text);
        else {
          const trick = norm.tricks.find((t) => t.kind === "spaced_url" && raw.includes(t.original));
          if (trick) { l.text = trick.original; l.index = raw.indexOf(trick.original); }
        }
      }
    }
    const linkFlagsSeen = new Set();
    for (const l of links) {
      for (const f of l.flags) {
        const [k, brand] = f.split(":");
        if (linkFlagsSeen.has(k)) continue;
        linkFlagsSeen.add(k);
        const s = LINK_SIGNALS[k];
        let sfx = brand ? " (" + brand.toUpperCase() + "): " + l.host : "";
        if (k === "spoofed") sfx = " — the brand sits in the subdomain; the real site is " + (l.root || rootDomain(l.host)) + " (" + l.host + ")";
        const linkType = k === "apk" ? "apk" : k === "spoofed" ? "phishing_link" : null;
        add("link_" + k, linkType, s.w, s.en + sfx, s.hi + sfx, l.text, l.index, s.kn + sfx, s.ta + sfx);
      }
    }
    const unknownLinks = links.filter((l) => !l.official);
    if (unknownLinks.length && signals.length && !linkFlagsSeen.size) {
      add("link_unknown", null, 10, "Contains a link to an unknown website together with other warning signs.", "अन्य चेतावनी संकेतों के साथ अनजान वेबसाइट का लिंक।", unknownLinks[0].text, unknownLinks[0].index, "ಇತರ ಎಚ್ಚರಿಕೆ ಸಂಕೇತಗಳ ಜೊತೆಗೆ ಅಪರಿಚಿತ ವೆಬ್‌ಸೈಟ್ ಲಿಂಕ್.", "பிற எச்சரிக்கை அறிகுறிகளுடன் அறியப்படாத இணையதள இணைப்பு.");
    }

    const upiProse = text.replace(/upi:\/\/pay\?[^\s<>"'`]+/gi, " ");
    const upi = upiProse.match(UPI_ID_RE);
    if (upi && /(pay|send|transfer|fee|charge|deposit|refund|bhej|भेज|शुल्क|paise|ಪಾವತಿ|ಕಳುಹಿಸಿ|ಶುಲ್ಕ|செலுத்த|அனுப்ப|கட்டணம்)/i.test(upiProse)) {
      add("upi_id_pay", "upi", 45, "Asks you to pay a personal UPI ID (" + upi[0] + "). Government offices and companies don't collect fees this way.", "निजी UPI ID (" + upi[0] + ") पर भुगतान माँगता है। सरकारी दफ़्तर/कंपनियाँ ऐसे फीस नहीं लेतीं।", upi[0], upi.index,
        "ಖಾಸಗಿ UPI ID (" + upi[0] + ") ಗೆ ಪಾವತಿಸಲು ಹೇಳುತ್ತದೆ. ಸರ್ಕಾರಿ ಕಚೇರಿ/ಕಂಪನಿಗಳು ಹೀಗೆ ಶುಲ್ಕ ಪಡೆಯುವುದಿಲ್ಲ.", "தனிப்பட்ட UPI ID (" + upi[0] + ") க்கு பணம் செலுத்தச் சொல்கிறது. அரசு அலுவலகங்கள்/நிறுவனங்கள் இப்படி கட்டணம் வாங்காது.");
    }

    const upiPayments = dissectUpi(raw + (raw === text ? "" : "\n" + text));
    const riskyPay = upiPayments.find((p) => p.flags.includes("suspicious_note") || p.flags.includes("brand_mismatch") || p.flags.includes("large_amount"));
    if (riskyPay) {
      const hot = riskyPay.flags.includes("suspicious_note") || riskyPay.flags.includes("brand_mismatch");
      const detail = [riskyPay.pn && ("name " + riskyPay.pn), riskyPay.pa && ("VPA " + riskyPay.pa), riskyPay.am && ("amount ₹" + riskyPay.am), riskyPay.tn && ("note “" + riskyPay.tn + "”")].filter(Boolean).join(", ");
      add("upi_payload", "upi", hot ? 84 : 36,
        "This UPI link pays someone — it does not receive money. Never enter your UPI PIN to get a refund or cashback. " + detail,
        "यह UPI लिंक किसी को भुगतान करता है — पैसे पाने का नहीं। रिफंड या कैशबैक के लिए UPI PIN कभी न डालें। " + detail,
        riskyPay.uri, riskyPay.index,
        "ಈ UPI ಲಿಂಕ್ ಹಣ ಕಳುಹಿಸುತ್ತದೆ, ಪಡೆಯುವುದಿಲ್ಲ. ರೀಫಂಡ್ / ಕ್ಯಾಶ್‌ಬ್ಯಾಕ್‌ಗೆ UPI PIN ಹಾಕಬೇಡಿ. " + detail,
        "இந்த UPI இணைப்பு பணம் அனுப்பும், பெறாது. ரீஃபண்ட் / கேஷ்பேக்கிற்கு UPI PIN போடாதீர்கள். " + detail);
    }

    // score: strongest signal counts fully, the rest add with diminishing weight
    const sorted0 = [...signals].sort((a, b) => b.weight - a.weight);
    let score = 0;
    sorted0.forEach((s, i) => { score += i === 0 ? s.weight : s.weight * 0.7; });
    if (sorted0.length >= 3) score += 10;
    const idset = new Set(signals.map((s) => s.id));
    const hasLink = [...idset].some((id) => id.startsWith("link_"));
    const hasPay = idset.has("advance_fee") || idset.has("upi_id_pay") || idset.has("upi_collect") || idset.has("upi_payload");
    if (idset.has("lottery_prize") && (hasPay || /processing\s*fee|registration\s*fee|fee\s*to\s*claim|pay\s*to\s*claim/i.test(text))) score = Math.max(score, 80);
    if (idset.has("job_task")) score = Math.max(score, 68);
    if (idset.has("investment")) score = Math.max(score, 76);
    if (idset.has("otp_ask")) score = Math.max(score, 90);
    if (idset.has("family_impersonation")) score = Math.max(score, family && family.weight >= 80 ? 86 : 55);
    if (idset.has("link_spoofed")) score = Math.max(score, 85);
    if (idset.has("fastag")) score = Math.max(score, hasLink || hasPay ? 78 : 64);
    if (idset.has("digital_arrest")) score = Math.max(score, 76);
    if ((idset.has("parcel_customs") || idset.has("electricity") || idset.has("kyc_block")) && (hasLink || idset.has("call_number") || hasPay)) score = Math.max(score, 72);
    if (idset.has("kyc_block") && /(block|suspend|deactivat|frozen|closed|band\s*ho)/i.test(text)) score = Math.max(score, 72);
    if (signals.length && score < 25) score = 25;
    score = Math.min(100, Math.round(score));

    let verdict = score >= 60 ? "scam" : signals.length ? "suspicious" : "safe";
    const preScore = score;
    const intents = score >= 20 && score <= 59 ? grayIntents(text) : [];
    let secondPass = { applied: false, reason: score >= 60 ? "clear_high" : "clear_low" };
    if (score >= 20 && score <= 59) {
      if (intents.length >= 3) score += 18;
      else if (intents.length === 2) score += 10;
      score = Math.min(100, score);
      verdict = score >= 60 ? "scam" : signals.length ? "suspicious" : "safe";
      secondPass = { applied: true, intents, from: preScore, to: score };
    }
    if (signals.length && verdict === "safe") { verdict = "suspicious"; score = Math.max(score, 25); }

    const sorted = [...signals].sort((a, b) => b.weight - a.weight);
    const scamType = pickType(sorted, verdict);
    const officialOnly = links.length > 0 && links.every((l) => l.official);
    const anatomy = {
      tricks: norm.tricks,
      domains: links.filter((l) => l.spoofedBrand).map((l) => ({ host: l.host, root: l.root, brand: l.spoofedBrand, official: false })),
    };
    return {
      verdict, score, scamType, signals: sorted,
      links: links.map((l) => ({ host: l.host, official: l.official, flags: l.flags, root: l.root || null, spoofedBrand: l.spoofedBrand || null })),
      upi: upiPayments,
      anatomy,
      secondPass,
      officialLinksOnly: officialOnly,
      advice: adviceFor(verdict, scamType, sorted),
      engine: "rules-v2",
    };
  }

  const ADVICE_LOCAL = [["No common scam signs found.", "ಸಾಮಾನ್ಯ ವಂಚನೆ ಸಂಕೇತಗಳು ಕಂಡುಬಂದಿಲ್ಲ. ಆದರೂ OTP / PIN ಯಾರಿಗೂ ಹೇಳಬೇಡಿ, ಲಿಂಕ್ ಬದಲು ನೇರವಾಗಿ ಬ್ಯಾಂಕ್ ಆ್ಯಪ್ ತೆರೆಯಿರಿ.", "பொதுவான மோசடி அறிகுறிகள் இல்லை. இருந்தாலும் OTP / PIN யாரிடமும் சொல்லாதீர்கள், இணைப்புக்குப் பதில் வங்கி ஆப்பை நேரடியாகத் திறங்கள்."], ["Do NOT click the link", "ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ, ನಂಬರ್‌ಗೆ ಕರೆ ಮಾಡಬೇಡಿ, ಉತ್ತರಿಸಬೇಡಿ.", "இணைப்பைக் கிளிக் செய்யாதீர்கள், எண்ணை அழைக்காதீர்கள், பதில் அனுப்பாதீர்கள்."], ["Never share OTP, UPI PIN, CVV or passwords", "OTP, UPI PIN, CVV ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್ ಯಾರಿಗೂ ಹೇಳಬೇಡಿ.", "OTP, UPI PIN, CVV அல்லது கடவுச்சொல்லை யாரிடமும் சொல்லாதீர்கள்."], ["Hang up. Police/CBI never do", "ಕರೆ ಕಡಿತಗೊಳಿಸಿ. ಪೊಲೀಸ್/CBI ವೀಡಿಯೊ ಕರೆಯಲ್ಲಿ 'ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್' ಮಾಡುವುದಿಲ್ಲ. ಕುಟುಂಬದವರೊಂದಿಗೆ ಮಾತನಾಡಿ, ನಂತರ 1930 ಗೆ ಕರೆ ಮಾಡಿ.", "அழைப்பைத் துண்டியுங்கள். காவல்துறை/CBI வீடியோ அழைப்பில் 'டிஜிட்டல் கைது' செய்யாது. குடும்பத்தினரிடம் பேசுங்கள், பிறகு 1930 அழையுங்கள்."], ["Check directly: open your bank", "ನೇರವಾಗಿ ಪರಿಶೀಲಿಸಿ: ಬ್ಯಾಂಕ್ / ವಿದ್ಯುತ್ ಮಂಡಳಿಯ ಅಧಿಕೃತ ಆ್ಯಪ್ ಅಥವಾ ವೆಬ್‌ಸೈಟ್ ತೆರೆಯಿರಿ, ಅಥವಾ ಶಾಖೆಗೆ ಭೇಟಿ ನೀಡಿ.", "நேரடியாகச் சரிபாருங்கள்: வங்கி / மின் வாரியத்தின் அதிகாரப்பூர்வ ஆப் அல்லது இணையதளத்தைத் திறங்கள், அல்லது கிளைக்குச் செல்லுங்கள்."], ["Decline any UPI collect request", "ನೀವು ಆರಂಭಿಸದ UPI ಕಲೆಕ್ಟ್ ರಿಕ್ವೆಸ್ಟ್ ತಿರಸ್ಕರಿಸಿ. ಹಣ ಪಡೆಯಲು PIN ಬೇಕಿಲ್ಲ.", "நீங்கள் தொடங்காத UPI கலெக்ட் கோரிக்கையை நிராகரியுங்கள். பணம் பெற PIN தேவையில்லை."], ["Don't install the app.", "ಆ್ಯಪ್ ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಬೇಡಿ. ಈಗಾಗಲೇ ಮಾಡಿದ್ದರೆ: ಮೊಬೈಲ್ ಡೇಟಾ ಆಫ್ ಮಾಡಿ, ಆ್ಯಪ್ ತೆಗೆದುಹಾಕಿ, ಬ್ಯಾಂಕ್‌ಗೆ ಕರೆ ಮಾಡಿ.", "ஆப்பை நிறுவாதீர்கள். ஏற்கனவே நிறுவியிருந்தால்: மொபைல் டேட்டாவை அணையுங்கள், ஆப்பை நீக்குங்கள், வங்கியை அழையுங்கள்."], ["Report the number/message on Sanchar Saathi", "ನಂಬರ್/ಸಂದೇಶವನ್ನು ಸಂಚಾರ್ ಸಾಥಿ → ಚಕ್ಷು (sancharsaathi.gov.in) ನಲ್ಲಿ ವರದಿ ಮಾಡಿ.", "எண்/செய்தியை சஞ்சார் சாத்தி → சக்ஷு (sancharsaathi.gov.in) இல் புகாரளியுங்கள்."], ["Lost money? Call 1930 immediately", "ಹಣ ಕಳೆದುಕೊಂಡಿರಾ? ತಕ್ಷಣ 1930 ಗೆ ಕರೆ ಮಾಡಿ (ಮೊದಲ ಗಂಟೆಗಳು ಮುಖ್ಯ) ಅಥವಾ cybercrime.gov.in ನಲ್ಲಿ ದೂರು ನೀಡಿ.", "பணம் இழந்தீர்களா? உடனே 1930 அழையுங்கள் (முதல் சில மணி நேரம் முக்கியம்) அல்லது cybercrime.gov.in இல் புகார் செய்யுங்கள்."]];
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
    if (type === "digital_arrest") push("Hang up. Police/CBI never do 'digital arrest' on a call or video call. TRAI, customs, FedEx and DHL never ask you to move money into a 'safe account'. Talk to family, then call 1930.", "कॉल काटें। पुलिस/CBI कॉल या वीडियो कॉल पर 'डिजिटल अरेस्ट' नहीं करती। TRAI, कस्टम, FedEx और DHL 'सेफ अकाउंट' में पैसे नहीं माँगते। परिवार से बात करें, फिर 1930 पर कॉल करें।");
    if (type === "otp") push("This is an OTP / verification-code theft attempt. Never read out, forward or type a code for a caller, even if they name your bank.", "यह OTP / वेरिफिकेशन कोड चुराने की कोशिश है। कॉल करने वाला बैंक का नाम ले तो भी कोड कभी न पढ़ें, न फॉरवर्ड करें।");
    if (type === "fastag") push("FASTag, toll and challan penalties are not collected through an SMS link. Recharge only inside the official NHAI or bank app.", "FASTag, टोल और चालान का जुर्माना SMS लिंक से नहीं भरते। रिचार्ज सिर्फ़ आधिकारिक NHAI या बैंक ऐप में करें।");
    if (type === "family") push("A new number plus 'don't call' plus a money request is a family impersonation scam. Phone your relative on the old number you already saved.", "नया नंबर, 'कॉल मत करना' और पैसे की माँग — परिवार बनकर ठगी। अपने रिश्तेदार को पहले से सेव पुराने नंबर पर फ़ोन करें।");
    if (type === "parcel") push("India Post, FedEx and DHL do not take customs or clearance fees on a link or a personal UPI ID. Track the parcel only on the courier's own site.", "India Post, FedEx और DHL लिंक या निजी UPI पर कस्टम फीस नहीं लेते। पार्सल सिर्फ़ कूरियर की अपनी साइट पर ट्रैक करें।");
    if (type === "lottery") push("A prize you never entered, especially one that asks for a processing fee, is a KBC / lottery scam. Do not pay to 'claim' it.", "जिस इनाम के लिए आपने हिस्सा नहीं लिया, और प्रोसेसिंग फीस माँगे, वह KBC / लॉटरी ठगी है। 'क्लेम' करने के लिए पैसे न दें।");
    if (type === "job") push("Part-time task jobs that pay you to like videos or rate products end in a deposit you never get back. Do not join the group or pay.", "वीडियो लाइक या रेटिंग की पार्ट-टाइम टास्क नौकरी आखिर में डिपॉज़िट माँगती है जो वापस नहीं मिलता। ग्रुप जॉइन न करें, पैसे न दें।");
    if (type === "investment") push("Guaranteed high returns, such as '300% returns', are a scam script. No real investment promises a fixed profit.", "'300% रिटर्न' जैसी गारंटीड कमाई ठगी का स्क्रिप्ट है। कोई असली निवेश पक्का मुनाफा नहीं बताता।");
    if (type === "kyc" || type === "electricity" || type === "fastag") push("Check directly: open your bank / electricity board's official app or website, or visit the branch.", "सीधे जाँचें: बैंक / बिजली विभाग का आधिकारिक ऐप या वेबसाइट खोलें, या शाखा जाएँ।");
    if (type === "upi" || ids.has("upi_collect") || ids.has("upi_payload")) push("Decline any UPI collect request you didn't start. Receiving money never needs your PIN.", "जो UPI कलेक्ट रिक्वेस्ट आपने शुरू नहीं की, उसे अस्वीकार करें। पैसे पाने में PIN नहीं लगता।");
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
  const TYPE_EN = { kyc: "KYC / PAN / bank account block", electricity: "Electricity disconnection", parcel: "Parcel / customs / courier", upi: "UPI collect / QR", lottery: "Lottery / prize", job: "Job / task scam", refund: "Fake refund", digital_arrest: "Digital arrest / police / TRAI / customs impersonation", investment: "Investment / trading", loan: "Instant loan app", phishing_link: "Phishing link / spoofed domain", apk: "Fake app / APK", otp: "OTP / verification-code theft", fastag: "FASTag / toll / challan", family: "Family impersonation (new number)", other: "Other online fraud" };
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
      "Disguise caught: " + ((r.anatomy && r.anatomy.tricks || []).map((t) => (t.original || "") + (t.decoded ? " → " + t.decoded : "")).filter(Boolean).join("; ") || "-"),
      "Spoofed domains: " + ((r.anatomy && r.anatomy.domains || []).map((d) => d.host + " (brand in subdomain, real root " + d.root + ")").join("; ") || "-"),
      "UPI pay links: " + ((r.upi || []).map((p) => [p.pa, p.pn, p.am && ("Rs " + p.am), p.tn].filter(Boolean).join(" / ")).join("; ") || "-"),
      "ScamShield risk score: " + r.score + "/100",
      "If money has left the account: call 1930 (National Cyber Crime Helpline) now, then paste this summary at https://cybercrime.gov.in",
      "",
      "Message received (exact text):",
      '"' + text + '"',
    ];
    return lines.join("\n");
  }

  const SCAM_TYPES = ["kyc", "electricity", "parcel", "upi", "lottery", "job", "refund", "digital_arrest", "investment", "loan", "phishing_link", "apk", "otp", "fastag", "family", "other"];
  const api = { analyze, analyzeLinks, extractIds, normalizeId, maskId, complaintSummary, normalizeText, dissectUpi, SCAM_TYPES, RULES };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.Detector = api;
})(typeof window !== "undefined" ? window : globalThis);
