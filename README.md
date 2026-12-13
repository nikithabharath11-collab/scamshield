# 🛡️ ScamShield · स्कैमशील्ड

**Paste a suspicious SMS, WhatsApp message, link or UPI ID → get a clear verdict (Likely scam / Suspicious / Looks safe), the reasons in plain English, Hindi, Kannada or Tamil with the trigger words highlighted, and exactly what to do next.**

Built for **Techfest IIT Bombay × AWS — Campus to Cloud (Round 1)** by Team SisOps.

## Live links
- **App (HTTPS, v4):** https://5q8f69mp69.execute-api.ap-south-1.amazonaws.com/
- **Code (v4):** https://github.com/nikithabharath11-collab/scamshield/tree/cursor/scamshield-v4-dea4
- **Demo video (2:50):** https://drive.google.com/file/d/1kMb-RXf3IlDOzoTEb53AA-IGCTHp_2rv/view?usp=sharing

v4 Lookup and TRAI/UPI intelligence classifies a phone number or UPI ID even with zero community reports: TRAI 1600 (official bank and government), TRAI 140 (promotional), foreign numbers, and known versus unknown UPI handles. **87/87** automated tests pass.


## The problem
Indians lost **₹22,845 crore** to cyber fraud in 2024, up from ₹7,465 crore in 2023, across **36.4 lakh** reported financial-fraud incidents (MHA / I4C, Lok Sabha, 22 Jul 2025). The scripts repeat: *"KYC expired"*, *"electricity will be cut tonight"*, *"parcel held at customs"*, *"enter PIN to receive refund"*, *"you are under digital arrest"*. These scams target first-time smartphone users, parents and grandparents, and they mostly work in Hindi and other Indian languages. Most fraud-awareness material is in English and comes as long PDFs.

## What it does
| Feature | Details |
|---|---|
| **Instant check** | A rule-based detector with 16 transparent rules and link analysis. Every signal shows its weight, a plain-language reason and the exact text it matched. The output is a 0–100 risk score and a verdict. |
| **Patterns covered** | KYC/PAN/account block, electricity disconnection, parcel/customs, UPI collect/QR/"PIN to receive", lottery/KBC, job/task scams, fake refund, digital arrest (CBI/TRAI/police), investment, instant-loan apps, OTP/PIN/CVV asks, bank-detail asks, APK/AnyDesk/screen-share, personal numbers to call, urgency, advance fees, paying a personal UPI ID |
| **Link analysis** | Shorteners (bit.ly…), raw IPs, punycode, risky TLDs (.xyz/.top…), **brand look-alikes** (e.g. `sbi-kyc-update.xyz`) vs official domains (`onlinesbi.sbi`, `*.gov.in`…), .apk downloads |
| **What to do now** | Advice tailored to the scam type: don't click or call, never share OTP/PIN, call **1930**, file at **cybercrime.gov.in**, report the number on **Sanchar Saathi → Chakshu** |
| **Anonymous reporting** | Saves only scam type, city and channel to DynamoDB. The message text and phone numbers are never stored. |
| **Scam map & trends** | Live dashboard by city, type and day. The 40 seeded **SAMPLE** reports are clearly labelled and shown grey; real reports are red. |
| **Family mode** | Ready-made bilingual WhatsApp warnings to send to parents, plus "Warn my family" on any result |
| **4 languages** | English, हिन्दी, ಕನ್ನಡ, தமிழ் — a selector covering the whole UI, every reason and every piece of advice. The detector also has Kannada and Tamil scam-keyword rules (e.g. *ವಿದ್ಯುತ್ … ಕಡಿತ*, *கேஒய்சி … முடக்கப்படும்*). |
| **Explainability highlights** | The words that triggered each rule are highlighted in the message (colour = weight). Tap or focus one to see a tooltip with the reason. |
| **UPI ID / phone lookup** | Phone numbers and UPI IDs are extracted from the message. If the user opts in when reporting, only an **HMAC-SHA256 hash** of each ID is counted in DynamoDB. `/analyze` and `GET /lookup?id=` show "reported N times" with a masked ID (`98XXXXXX10`, `be***@ybl`). Raw IDs are never stored. |
| **One-tap report** | For scam verdicts: **Call 1930** (`tel:1930`), **Open cybercrime.gov.in**, and a pre-filled complaint summary (date, channel, scam type, masked IDs, warning signs) with a Copy button. |
| **Simple mode** | For elders: large text, high contrast, a big verdict and a **🔊 Read aloud** button (browser `speechSynthesis` in the chosen language). It reads out automatically in simple mode. |
| **Screenshot OCR** | Upload a screenshot of the SMS/WhatsApp. **tesseract.js** reads it in the browser (eng + hin/kan/tam), with no server cost, and the text is checked. |
| **Shareable scam-alert card** | Generates a 1080×1080 PNG alert card (verdict, scam type, top warning signs, 1930) to download or share, plus a `wa.me` WhatsApp share link. |
| **Never breaks** | The *same* `detector.js` runs in Lambda and in the browser. If the API is unreachable, checks run on the phone, reports are queued in localStorage and stats are computed locally. |
| **Optional AI** | An "Explain more" button using Amazon Bedrock (Nova Lite). It sits behind a flag and is **off by default**; the app works fully without it. |

## Architecture
```mermaid
flowchart LR
  U["📱 User (mobile browser)"] -->|"HTTPS (one origin)"| APIGW["API Gateway<br/>HTTP API (throttled)"]
  APIGW -->|"GET / and static files"| L
  APIGW -->|"/analyze /reports /stats /lookup"| L["AWS Lambda<br/>Node.js 22 · arm64<br/>rule-based detector"]
  L -->|"fetch static files (cached 60 s)"| S3[("S3 bucket<br/>static frontend")]
  U -.->|"target, once account is verified"| CF["Amazon CloudFront + OAC"]
  CF -.-> S3
  L -->|"Put / Query"| DDB[("DynamoDB<br/>on-demand · TTL 180d")]
  L -.->|"optional, flag off"| BR["Amazon Bedrock<br/>Nova Lite"]
  L --> CW["CloudWatch Logs (7-day)"]
  U -.->|"API down?"| OFF["Same detector.js<br/>runs on device + localStorage"]
```

### AWS services and why
| Service | Why |
|---|---|
| **S3 (+ CloudFront when available)** | Holds the static frontend. **Live now:** CloudFront is pending account verification on our new account, so the Lambda serves the files from the bucket over the API Gateway's HTTPS endpoint (one origin for app and API; the deploy bundles the JS into one file so a page load is only ~4 requests). With `UseCloudFront=true` the bucket becomes private behind CloudFront + OAC. |
| **API Gateway HTTP API** | The cheapest, simplest API front door. It has built-in CORS and throttling (10 rps, burst 20) to protect the Free plan. |
| **AWS Lambda (Node.js, arm64)** | Pay-per-request with no servers to run. arm64 is cheaper. One function holds all routes, and the detector has no dependencies. |
| **DynamoDB (on-demand)** | Serverless key-value store for anonymous reports and hashed ID counters (`pk=ID#<hmac>`, atomic `ADD`). Single-partition `pk=REPORT, sk=<time>#<id>` means newest-first reads with one Query and no Scans. TTL auto-deletes reports after 180 days. |
| **CloudWatch Logs** | Errors only, kept for 7 days. Message text is never logged. |
| **Amazon Bedrock (optional)** | Gives a simpler, conversational explanation for elders. It is off by default and the app degrades gracefully without it. |
| **AWS SAM** | The whole stack is infrastructure as code, deployed with one command in `ap-south-1` (Mumbai). |

## Repo layout
```
frontend/          index.html, styles.css, app.js, api.js, i18n.js, facts.js, config.js
                   + detector.js / stats.js / sample-reports.js (copied from backend by `npm run sync`)
backend/src/       index.js (Lambda handler), detector.js, stats.js, store.js, sample-reports.js
backend/tests/     detector, handler and upgrade tests (node --test)
frontend/ocr.js    lazy-loads tesseract.js for screenshot OCR
infra/template.yaml  AWS SAM template
scripts/deploy.sh    one-command deploy   · scripts/dev-server.js local server · scripts/screenshots.py + scripts/e2e_upgrades.py UI tests (Playwright)
docs/              idea-brief.md, build-summary.md, demo-script.md
screenshots-docs/  screenshots of key screens
```

## Run locally (no AWS needed)
```bash
npm test                      # 87/87 automated tests: detector, Lambda handler, Lookup and TRAI/UPI intelligence
python scripts/e2e_upgrades.py http://localhost:5173   # 8 UI checks (Playwright)
npm run dev                   # http://localhost:5173  (real Lambda handler behind /api, file storage)
OFFLINE=1 node scripts/dev-server.js 5174   # demo offline mode: API returns 503, app keeps working
```

## Deploy
See [DEPLOY.md](DEPLOY.md). Once AWS credentials are configured, it is one command: `bash scripts/deploy.sh`

## Privacy and safety
- Message text is analysed in memory and never stored or logged. Reports keep only type, city, channel, score and time.
- The user ID is anonymous, and there is no login.
- Verdicts are guidance, not a guarantee. The app always points to 1930, cybercrime.gov.in and Chakshu.

## Sources for the facts shown in the app
- MHA / I4C, Lok Sabha Unstarred Q.344 (22 Jul 2025): NCRP complaints, ₹22,845.73 Cr lost in 2024, ₹5,489 Cr saved, 1930 helpline. <https://sansad.in/getFile/lsapps/loksabhaquestions/annex/185/AU344_PAfnK3.pdf>
- MHA, Rajya Sabha Unstarred Q.1505 (12 Mar 2025): 1,23,672 digital-arrest incidents and ₹1,935.51 Cr in 2024. Related PIB release: <https://www.pib.gov.in/PressReleseDetailm.aspx?PRID=2077948>
- NCRB, *Crime in India 2024*: 1,01,928 cybercrime cases, 72.6% with fraud as the motive. Reported by The Hindu, 7 May 2026: <https://www.thehindu.com/news/national/rise-in-cybercrime-but-overall-crime-rate-dropped-in-2024-says-latest-ncrb-report/article70948292.ece>
- DoT / PIB (5 Feb 2026): Chakshu, 7.7 lakh citizen inputs and 39.43 lakh connections disconnected. <https://www.pib.gov.in/PressReleseDetailm.aspx?PRID=2223779>
- Sanchar Saathi / Chakshu: <https://sancharsaathi.gov.in/sfc/> · National Cyber Crime Reporting Portal: <https://cybercrime.gov.in>
- RBI Annual Report 2025-26, fraud analysis: <https://www.rbi.org.in/SCRIPTs/AnnualReportPublications.aspx?Id=1466>

*The example scam messages in the app were written for the demo, modelled on patterns from the advisories above. The 40 trend reports are synthetic SAMPLE data, flagged `sample: true`.*
