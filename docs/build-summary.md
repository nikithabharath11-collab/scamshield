# Build Summary — ScamShield on AWS

![ScamShield Build Summary](diagrams/00-banner-build-summary.png)

Team **SisOps** · Nikitha Bharath (team leader) & Nanditha Bharath · Techfest IIT Bombay × AWS, Campus to Cloud, Round 1

> **✅  Live on AWS right now**
>
> App (HTTPS): https://5q8f69mp69.execute-api.ap-south-1.amazonaws.com/
>
> API, same origin: /health · /analyze · /reports · /stats · /lookup
>
> Region: ap-south-1 (Mumbai) · AWS Free Tier · infrastructure as code with AWS SAM
>
> Demo video (2:50): https://drive.google.com/file/d/1kMb-RXf3IlDOzoTEb53AA-IGCTHp_2rv/view?usp=sharing
>
> Code: https://github.com/nikithabharath11-collab/scamshield/tree/cursor/scamshield-v4-dea4

## 1. What we built

A mobile-first web app where anyone can paste a suspicious SMS, WhatsApp message, link or UPI ID, or upload a screenshot, and get a **transparent scam verdict**: a 0–100 risk score, the trigger words highlighted in the message, reasons in English, Hindi, Kannada and Tamil, and concrete next steps (1930, cybercrime.gov.in, Sanchar Saathi Chakshu).

Around that core sit anonymous reporting that feeds a city-level scam map, a hashed UPI ID / phone lookup, one-tap reporting with a pre-filled complaint, an elder-friendly Simple mode with read-aloud, in-browser screenshot OCR, a WhatsApp alert card, Family mode, and a full offline fallback.

## 2. AWS architecture

- **One HTTPS origin.** API Gateway serves both the app and the API. GET / and GET /{proxy+} invoke the Lambda, which serves the static files from S3 with a 60-second in-memory cache; the API routes go to the same Lambda and DynamoDB.
- **Few requests per page.** The deploy bundles the JS into one file, so a page load is about 4 requests. That matters because new AWS accounts get 10 concurrent Lambda executions.
- **CloudFront is ready, not required.** The template supports UseCloudFront=true|false. Once CloudFront is enabled on the account, one re-deploy puts the CDN with Origin Access Control in front of a private bucket.

![AWS architecture](diagrams/04-aws-architecture.png)

*Figure 1 · Live architecture. Solid lines are live today; dashed boxes are in the SAM template but switched off (Bedrock) or waiting on account verification (CloudFront). If the API is unreachable, the same detector.js runs in the browser.*

## 3. AWS services and why we chose them

| Service | How ScamShield uses it | Why this choice |
|---|---|---|
| **Amazon API Gateway** (HTTP API) | Routes GET /health, POST /analyze, POST /reports, GET /stats, GET\|POST /lookup, POST /explain, plus GET / and GET /{proxy+} for the app | Cheaper and simpler than a REST API; built-in CORS; throttling (10 rps, burst 20) protects the Free plan |
| **AWS Lambda** (Node.js 22, arm64, 256 MB) | One function: rule-based detector, report validation, stats aggregation, hashed lookups, static-file serving | No servers to run, pay per request; arm64 costs less; no npm dependencies (AWS SDK v3 ships in the runtime) |
| **Amazon DynamoDB** (on-demand) | Anonymous reports (pk=REPORT, sk=time#uuid) and hashed ID counters (pk=ID#hash, sk=COUNT); TTL 180 days; SSE on | Serverless; newest reports in one Query with no Scan; atomic counters with UpdateItem ADD; TTL keeps data minimal |
| **Amazon S3** | Holds the static frontend (HTML/CSS/JS, no build step) | Cheapest, simplest static hosting; becomes a private bucket behind CloudFront when enabled |
| **Amazon CloudWatch Logs** | Lambda error logs, 7-day retention | Debugging without long-term storage; message text is never logged |
| **Amazon Bedrock** (Nova Lite) — *off* | POST /explain uses the Converse API with the rule-engine result as context | Optional simpler explanation for elders; behind a CloudFormation parameter and a frontend flag; IAM permission only added when on |
| **Amazon CloudFront + OAC** — *pending* | HTTPS CDN in front of S3 (PriceClass_200 includes Indian edge locations) | Fast loads on mobile networks and S3 never public; waiting on account verification |
| **AWS SAM / CloudFormation** | infra/template.yaml defines everything; scripts/deploy.sh builds, deploys, uploads and smoke-tests | Reproducible one-command deploy to ap-south-1 (Mumbai), close to users |

## 4. Request lifecycle: POST /analyze

![/analyze sequence diagram](diagrams/05-analyze-sequence.png)

*Figure 2 · What happens in the second after a user taps Check.*

| Route | Method | What it does |
|---|---|---|
| /analyze | POST | Runs the detector on the text (max 4,000 characters, otherwise 413) and returns verdict, score, signals, links, advice and report counts for any phone/UPI IDs found (masked) |
| /reports | POST | Saves an anonymous report: enum type, city (sanitised, 40 chars max), enum channel, score; with opt-in, up to 5 hashed IDs are counted |
| /stats | GET | Aggregates reports by city, type and day for the scam map |
| /lookup | GET · POST | “Reported N times” for one UPI ID or phone number, by hash |
| /explain | POST | Optional Bedrock explanation; disabled by default |
| /health | GET | Smoke test used by the deploy script |

## 5. Detection pipeline

![Detection pipeline](diagrams/06-detection-pipeline.png)

*Figure 3 · From raw text to an explained verdict. Numbers are the rule weights in backend/src/detector.js.*

1. **Normalise.** Input is capped at 4,000 characters; phone numbers and UPI IDs are extracted and normalised (phones to 10 digits, UPI IDs to lower case).
2. **Match rules in every language at once.** There is no separate language-detection step: each of the 16 rules carries regex patterns for English/Hinglish, Hindi, Kannada and Tamil, so a message in any of them is caught. Each rule counts once.
3. **Link forensics.** Shorteners, raw IPs, punycode, risky TLDs, .apk downloads, many hyphens and brand look-alikes (e.g. sbi-kyc-update.xyz) checked against an allow-list of official domains such as onlinesbi.sbi and *.gov.in.
4. **Score.** The strongest signal counts in full, the others add 70% of their weight, and three or more signals add 10 (capped at 100). 60+ is Likely scam, 25–59 Suspicious, below 25 Looks safe. A negation guard stops genuine bank OTP SMS (“Do **not** share OTP”) from being flagged.
5. **Explain.** Every signal carries a reason in all four languages and the matched text span, which drives the highlights; advice is chosen by scam type.

## 6. Privacy by design

![Privacy design](diagrams/07-privacy-design.png)

*Figure 4 · Raw identifiers never reach the database. Only salted HMAC-SHA256 hashes and counts are stored.*

| Data | Stored? | How |
|---|---|---|
| Message text | ❌ Never | Analysed in memory in /analyze; never written to DynamoDB or CloudWatch |
| Phone numbers / UPI IDs | Hash only, with opt-in | HMAC-SHA256 of kind:value with a per-stack secret (ID_SALT), truncated to 40 hex chars; counter via atomic ADD; UI shows masked forms (98XXXXXX10, ky***@ybl) |
| Report | ✅ Minimal | Enum scam type, city (40 chars max), enum channel, score, time; TTL deletes after 180 days |
| Identity | ❌ None | No login and no account; anonymous by default |

## 7. Cost on the AWS Free Tier

Everything is pay-per-use with no always-on servers, so idle cost is effectively ₹0. Free-tier allowances below are as published on aws.amazon.com/free (checked 30 Nov 2026).

| Service | Our usage pattern | Free Tier position | Cost guard in our build |
|---|---|---|---|
| AWS Lambda | One short invocation per check, report or page asset | Always free: 1 million requests and 400,000 GB-seconds per month | arm64; 256 MB; 10 s timeout; no dependencies |
| Amazon API Gateway (HTTP API) | One call per request | Covered by Free plan credits (USD 100 at sign-up, up to USD 200, for 6 months) | Throttle 10 rps, burst 20 |
| Amazon DynamoDB | Small items: reports and hash counters | Always free: 25 GB storage (plus 25 WCU / 25 RCU for provisioned tables); on-demand requests use the credits | On-demand; no Scans; TTL 180 days |
| Amazon S3 | A few static files | Covered by Free plan credits | Lambda caches files for 60 s |
| Amazon CloudWatch Logs | Error logs only | Always free: 5 GB of log data per month | 7-day retention; no message text |
| Amazon Bedrock | Not used (flag off) | — | Off by default; no IAM permission unless enabled |
| OCR, read-aloud, alert card | Run in the user’s browser | No AWS cost | tesseract.js lazy-loaded; speechSynthesis; canvas PNG |

## 8. Key engineering decisions

1. **One detector, two runtimes.** backend/src/detector.js is dependency-free and runs in Lambda and in the browser. A unit test checks that the two copies are byte-identical. If the API is unreachable the app analyses on the device, queues reports in localStorage and computes trends locally, so the live demo can’t break.
2. **Explainable rules over a black box.** 16 weighted rules plus link forensics, each with a reason and the matched text.
3. **Privacy by design.** No message text stored or logged; IDs only as salted hashes; minimal, auto-expiring reports.
4. **No-cost client features.** OCR (tesseract.js, loaded only when a screenshot is chosen), voice readout (speechSynthesis) and the alert card (canvas PNG + wa.me link) add nothing to the AWS bill.
5. **Honest data.** The 40 seed reports use a fixed seed, are flagged sample: true, shown grey and labelled SAMPLE. Every statistic in the app links to an official source.

## 9. Testing and QA

| Suite | What it covers | Result |
|---|---|---|
| npm test (node --test) | Detector scam cases and false-positive guards, link analysis, handler routes and validation, report → stats round-trip, Bedrock-disabled path, detector copy parity; upgrade tests for Kannada/Tamil scam and genuine-OTP cases, highlight spans, phone/UPI extraction and masking, complaint summary, hashed counters + lookup (no raw ID written to disk), TRAI number-series and UPI-handle intelligence, static-file serving | ✅ **87 / 87** pass |
| scripts/e2e_upgrades.py (Playwright, 390×844) | Run **against the live AWS site**: Kannada UI + rules, Tamil UI + rules, highlight tooltips, one-tap report links + complaint copy, alert card PNG + wa.me link, Simple mode + voice, ID extraction + lookup, screenshot OCR → verdict | ✅ **8 / 8** pass |
| scripts/screenshots.py (Playwright) | Happy path: check a message, submit a report, see it on the map, switch to Hindi, repeat with the API down (offline mode) | ✅ Online and offline, no JS errors |

## 10. Development timeline

![Development timeline](diagrams/08-dev-timeline.png)

*Figure 5 · Milestones from the Git history of the public repository.*

| When (IST) | Milestone |
|---|---|
| 29 Nov 2026 | Research of I4C / DoT advisory patterns and official statistics; rule-based detector, Lambda handler, storage and tests (test-driven); mobile-first Hindi/English frontend with offline fallback, scam map and Family mode; SAM template and one-command deploy for ap-south-1; Playwright happy path, screenshots and README |
| 30 Nov 2026, 09:13 | S3 static-website fallback while CloudFront waits on account verification |
| 30 Nov 2026, 09:37 | Frontend served over HTTPS through the API Gateway HTTP API |
| 30 Nov 2026, 10:03 | Round-1 upgrades: Kannada/Tamil, explainable highlights, hashed UPI/phone lookup, one-tap 1930 report, Simple mode + voice, screenshot OCR, WhatsApp alert card; Lambda serves the app with bundled JS |
| 30 Nov 2026, 10:57 | v2 demo video linked from README and docs; then these diagrams and the submission documents |

## 11. Limitations and next steps

- Rules can miss new scripts, and attackers adapt. **Next:** crowd-sourced rule updates from reports, and an optional ML / Bedrock second opinion.
- English, Hindi, Kannada and Tamil today. **Next:** Telugu, Marathi, Bengali and voice input.
- City input is free text. **Next:** a normalised city list or a geo lookup.
- CloudFront is defined but waiting on account verification. **Next:** switch UseCloudFront=true with one re-deploy.
