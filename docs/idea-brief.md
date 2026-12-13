# Idea Brief — ScamShield (स्कैमशील्ड)

![ScamShield Idea Brief](diagrams/00-banner-idea-brief.png)

Team **SisOps** · Nikitha Bharath (team leader) & Nanditha Bharath · Techfest IIT Bombay × AWS, Campus to Cloud, Round 1

> **🛡️  ScamShield in one line**
>
> A free, no-login web app: paste a suspicious SMS, WhatsApp message, link or UPI ID (or upload a screenshot) and get a clear verdict — **Likely scam / Suspicious / Looks safe** — with the exact trigger words highlighted, the reasons in English, हिन्दी, ಕನ್ನಡ or தமிழ், and one-tap routes to **1930**, **cybercrime.gov.in** and **Sanchar Saathi Chakshu**.
>
> Live app: https://5q8f69mp69.execute-api.ap-south-1.amazonaws.com/
>
> Demo video (2:50): https://drive.google.com/file/d/1kMb-RXf3IlDOzoTEb53AA-IGCTHp_2rv/view?usp=sharing
>
> Code: https://github.com/nikithabharath11-collab/scamshield/tree/cursor/scamshield-v4-dea4

## 1. The problem: a five-second decision, made in panic

Fraud in India no longer needs malware. It needs one believable message and a few seconds of panic. The official 2025 numbers show how large that gap is — and that **reporting quickly is what gets money back**.

![2025 fraud statistics](diagrams/10-stats-2025.png)

*Figure 1 · India, calendar year 2025. Source: PIB, 11 Feb 2026 (PRID 2226441), citing the MHA / I4C reply in the Rajya Sabha.*

> **📩  Messages Indian phones receive every day**
>
> “Dear Customer, your SBI YONO account will be blocked today. Update your PAN KYC immediately: http://sbi-kyc-update.xyz/login”
>
> “Dear consumer, your electricity power will be disconnected tonight at 9.30 pm… contact our electricity officer.”
>
> “This is CBI officer Rajesh. A parcel with drugs in your name is seized… you are under digital arrest.”
>
> *Examples written for the demo, modelled on patterns in I4C and DoT advisories.*

### Why existing help arrives too late

- **The decision happens in seconds.** The script is built on urgency — “today”, “tonight”, “immediately” — so people act before they think.
- **Advice is in the wrong format.** Most advisories are long English PDFs, while the people targeted often read Hindi, Kannada, Tamil or Hinglish first.
- **People don’t know the official path.** Many have never heard of the 1930 helpline, cybercrime.gov.in or Chakshu, even though those are what freeze payments and disconnect fraud numbers.
- **Yes/no tools don’t teach.** A bare “spam” label doesn’t tell a parent *why* the message is fake, so the next variant works again.

## 2. Who it is for

| Who | What they face | What ScamShield gives them |
|---|---|---|
| 👵 Parents, grandparents and first-time smartphone users (Tier-2 / Tier-3 India) | KYC, electricity-bill (DISCOM), parcel and “digital arrest” scripts, often in English | Simple mode with large text and read-aloud, a verdict in their language, and plain next steps |
| 🧑‍🎓 Students and young earners | “Part-time task job” and fake trading-group lures on Telegram and WhatsApp | Job/task and investment rules, plus link forensics for shorteners and look-alike sites |
| 👩‍💻 The tech-savvy child protecting a parent | Can’t be on call every time a parent gets a scary SMS | A link to share, Family mode warnings and a WhatsApp alert card to send to the family group |
| 📱 Any Indian phone user | A message that *might* be real and a few seconds to decide | A five-second check before clicking, paying or calling back |

## 3. A day in the life: Kamala’s KYC SMS

*Illustrative persona.* Kamala is a grandmother in Mysuru who reads Kannada comfortably and English slowly. Her grandson has shared the ScamShield link on WhatsApp and switched on Simple mode for her.

![Persona journey](diagrams/02-persona-journey.png)

*Figure 2 · From panic to action in three steps. Every screen in this journey exists in the live app today.*

| Moment | Without ScamShield | With ScamShield |
|---|---|---|
| The SMS arrives | Panic: “my pension account will be blocked” | Same panic — but she knows there is a place to check |
| Deciding | Taps the link, which looks like SBI | Pastes or screenshots the SMS; a big 🚨 **Likely scam** verdict is read aloud in Kannada |
| Understanding | No idea what was wrong | Sees “blocked today”, “KYC” and the fake *sbi-kyc-update.xyz* highlighted, each with a reason |
| Acting | Shares OTP; money is gone; doesn’t know about 1930 | Doesn’t click, opens the bank app directly, reports the number on Chakshu, and shares an alert card with the family |

## 4. How it works

1. **Paste or upload.** Any SMS, WhatsApp text, link or UPI ID, or a screenshot that is read on the device with OCR. No login and no install, in any phone browser.
2. **Check.** A rule-based detector on AWS Lambda scores **16 India-specific scam patterns** (written in English, Hinglish, Hindi, Kannada and Tamil) plus **link forensics**: shorteners, raw IPs, punycode, risky TLDs, .apk downloads and **brand look-alikes** such as *sbi-kyc-update.xyz* checked against official domains.
3. **Verdict.** A **0–100 risk score**: 60 or more is 🚨 Likely scam, 25–59 is ⚠️ Suspicious, below 25 is ✅ Looks safe.
4. **Explain.** Each reason comes with the exact words that triggered it, highlighted in the message, in the user’s chosen language.
5. **Act.** Advice matched to the scam type, with one tap to call 1930, open cybercrime.gov.in with a pre-filled complaint, report on Chakshu, or warn the family on WhatsApp.

![User flow](diagrams/01-user-flow.png)

*Figure 3 · User flow: message → check → verdict → explanation → official action.*

### Worked example: the real output for the KYC SMS

| Signal (rule) | Weight | Matched text | Reason shown to the user |
|---|---|---|---|
| KYC / account block | 35 | “PAN KYC immediately: http://sbi-kyc-update” | Threatens that your KYC / PAN / account will be blocked. Banks never ask you to update KYC through an SMS link. |
| Link: brand look-alike | 35 | sbi-kyc-update.xyz | Fake look-alike of a real brand’s website (SBI) |
| Link: risky TLD | 20 | sbi-kyc-update.xyz | .xyz, .top, .click… are commonly used by scam sites |
| Urgency | 15 | “immediately” | Creates panic and a short deadline so you act before you think |
| Link: many hyphens | 10 | sbi-kyc-update.xyz | Odd website name with many hyphens |
| **Result** | **100 / 100** |  | 🚨 **Likely scam** · type: KYC · advice: don’t click, never share OTP/PIN, check in the official bank app, report on Chakshu, call 1930 if money was lost |

*Scoring: the strongest signal counts in full, every other signal adds 70% of its weight, and three or more signals add a bonus of 10 (capped at 100).*

## 5. Features

| Feature | What it does | Why it matters for Bharat |
|---|---|---|
| 🔎 Instant, explainable check | 16 weighted rules + link forensics, a 0–100 score, and trigger words highlighted with tooltips | Users learn the pattern, so they trust the result and spot the next scam themselves |
| 🗣️ Four languages | Full UI, reasons and advice in English, हिन्दी, ಕನ್ನಡ, தமிழ்; Kannada and Tamil scam-keyword rules | Scams arrive in regional languages; so does the help |
| 👓 Simple mode + read-aloud | Large text, high contrast, a big verdict, and 🔊 read-aloud using the browser’s speech engine | Made for elders and low-literacy users |
| 📞 One-tap reporting | Call 1930, open cybercrime.gov.in, copy a pre-filled complaint (date, channel, type, masked IDs, warning signs) | Reporting in the first hours is what saves money |
| 🔐 UPI ID / phone lookup | Shows “reported N times” from community reports; IDs stored only as salted HMAC-SHA256 hashes and shown masked | Community warning without building a database of personal numbers |
| 🖼️ Screenshot OCR | tesseract.js reads English, Hindi, Kannada and Tamil screenshots inside the browser | Many people can’t copy text from a chat |
| 💬 WhatsApp alert card | A 1080×1080 PNG with the verdict, scam type, top warning signs and 1930, plus a wa.me share link | WhatsApp is where these scams spread; the warning travels the same way |
| 🗺️ Scam map & trends | Anonymous reports (type, city, channel) by city, type and day; 40 seeded reports are labelled SAMPLE and shown grey | A local early-warning signal |
| 📴 Works offline | The same detector.js runs in the browser if the network or API fails; reports queue on the device | Patchy 2G/4G should not switch the protection off |

## 6. How ScamShield compares

ScamShield is designed to **work alongside** the tools Indians already have, not to replace them. The comparison below is about what each tool is built to do.

|  | ScamShield | Truecaller | Sanchar Saathi · Chakshu | Generic phishing / URL checkers |
|---|---|---|---|---|
| Built to | Check a message, link or UPI ID and explain the verdict | Identify callers and label spam calls and SMS | Let citizens report suspected fraud calls, SMS and WhatsApp messages to DoT | Check whether a URL is on a blocklist or has a bad reputation |
| Reads the message text (KYC, “PIN to receive”, digital arrest) | ✅ 16 India-specific rules | Partly: spam labelling, mainly by sender | ➖ A reporting form, not a checker | ❌ URL only |
| Explains why, with highlighted words | ✅ | ➖ Labels and community reports | ➖ | ➖ Usually a verdict or score only |
| Indian-language explanations | ✅ EN · HI · KN · TA | ✅ App available in many Indian languages | ✅ Portal in several languages | Mostly English |
| Routes to 1930 / NCRP / Chakshu | ✅ One tap | ➖ | ✅ It *is* the Chakshu channel | ➖ |
| Install / login | None: any browser | App install | Web portal or app; reporting needs mobile OTP | Web, usually no login |
| Main strength | Explainable, India-specific, action-oriented | Large community database of numbers | Official action: fraud numbers get disconnected | Wide coverage of known malicious URLs |

*Comparison based on each product’s publicly described purpose. ✅ core capability · ➖ partial or not the focus · ❌ not covered.*

> **🤝  Complement, don’t compete**
>
> Chakshu reports have already led to fraudulent connections being disconnected at scale (DoT / PIB, 5 Feb 2026: 7.7 lakh citizen inputs, 39.43 lakh connections disconnected). ScamShield’s job is to get more people to that official step, sooner, by explaining the scam in their own language at the moment it arrives.

## 7. Why it is innovative

- **Explainable, not a black box.** Every verdict shows the exact words and links behind it, so elders can trust it and learn from it.
- **Built for Indian fraud.** UPI collect and the “PIN to receive money” lie, KYC/PAN, DISCOM bills, India Post parcels, CBI/TRAI digital arrest and Telegram task jobs, in Hinglish, Hindi, Kannada and Tamil.
- **Detection is connected to action.** 1930, NCRP and Chakshu are one tap away, with a pre-filled complaint and a family alert card.
- **Private community signal.** Reported UPI IDs and numbers are counted as salted hashes only, never stored raw.
- **One detector, two runtimes.** The same detector runs in Lambda and in the browser (a unit test checks the two copies are byte-identical), so the app keeps working offline.

## 8. Bharat impact

| Impact lever | How ScamShield delivers it |
|---|---|
| 🛑 Prevention at the moment of decision | A five-second check breaks the urgency script before money moves. The cheapest fraud to fight is the one that never happens. |
| ⏱️ Faster reporting | Every Likely-scam result points to 1930 and cybercrime.gov.in. Official data shows reporting in time saved more than ₹8,189 crore by 31 Dec 2025. |
| 🌏 Reach | Free, no install, four languages, Simple mode, works offline, shareable on WhatsApp. |
| 💸 Near-zero running cost | Serverless on the AWS Free Tier in Mumbai: no always-on servers, idle cost about ₹0, and it scales with traffic without ops work. |

## 9. Roadmap

![Roadmap](diagrams/03-roadmap.png)

*Figure 4 · What is live today, what comes next, and what comes later.*

## Sources

- PIB, 11 Feb 2026 — MHA / I4C, Rajya Sabha (2025 complaints, losses and CFCFRMS savings): https://www.pib.gov.in/PressReleseDetailm.aspx?PRID=2226441
- DoT / PIB, 5 Feb 2026 — Chakshu citizen inputs and disconnections: https://www.pib.gov.in/PressReleseDetailm.aspx?PRID=2223779
- Sanchar Saathi / Chakshu: https://sancharsaathi.gov.in/sfc/ · National Cyber Crime Reporting Portal: https://cybercrime.gov.in · full source list and code: https://github.com/nikithabharath11-collab/scamshield/tree/cursor/scamshield-v4-dea4
