# Build Summary — ScamShield

## What we built
A mobile-first web app where anyone can paste a suspicious SMS, WhatsApp message, link or UPI ID and get a transparent scam verdict, with reasons in Hindi and English, a 0–100 risk score and concrete next steps (1930, cybercrime.gov.in, Sanchar Saathi Chakshu). It also includes anonymous reporting that feeds a city-level scam map, a Family mode for WhatsApp warnings, and an offline mode.

## AWS architecture
**Live deployment (Round 1):** CloudFront is pending account verification on our new AWS account, so the **HTTPS Amazon API Gateway HTTP API** serves both the app (`GET /` and `GET /{proxy+}` proxied to the S3 static website) and the API routes (**Lambda + DynamoDB**), on one HTTPS origin in ap-south-1 (Mumbai).
- App (HTTPS): https://xdcqn1cta0.execute-api.ap-south-1.amazonaws.com/
- API: same origin (`/health`, `/analyze`, `/reports`, `/stats`)

The SAM template supports both modes (`UseCloudFront=true|false`). Once CloudFront is enabled on the account, one re-deploy puts the HTTPS CDN with Origin Access Control in front of a private bucket, as shown below.

```
Live now:  Phone browser ──HTTPS──> API Gateway HTTP API ──(GET /*)──> S3 static website
Target:    Phone browser ──HTTPS──> CloudFront ──OAC──> S3 (private, static site)
      │
      └──fetch──> API Gateway (HTTP API, throttled) ──> Lambda (Node.js 22, arm64) ──> DynamoDB (on-demand)
                                                             └──(optional flag)──> Amazon Bedrock (Nova Lite)
```

| AWS service | How we use it | Why this choice |
|---|---|---|
| **Amazon S3** | Holds the static frontend (HTML/CSS/JS, no build step). Live now as an S3 static website; with CloudFront it becomes a private bucket with Block Public Access on. | Cheapest, simplest static hosting |
| **Amazon CloudFront** *(pending account verification)* | HTTPS CDN in front of S3 using Origin Access Control; PriceClass_200 includes Indian edge locations. Defined in the template and switched on with `UseCloudFront=true`. | Fast loads on mobile networks, free TLS, and S3 is never public |
| **Amazon API Gateway (HTTP API)** | 5 routes: `GET /health`, `POST /analyze`, `POST /reports`, `GET /stats`, `POST /explain` | About 70% cheaper than REST APIs. Built-in CORS, plus throttling (10 rps / burst 20) to protect the Free plan |
| **AWS Lambda** | One Node.js function: rule-based detector, report validation, stats aggregation | No servers to run, pay-per-request. arm64 for lower cost. No npm dependencies, because AWS SDK v3 ships in the runtime. |
| **Amazon DynamoDB** | On-demand table: `pk="REPORT"`, `sk="<ISO time>#<uuid>"`, TTL 180 days, SSE on | Serverless and free-tier friendly. Newest reports come back in one Query with no Scan. TTL keeps data minimal. |
| **Amazon CloudWatch Logs** | Lambda error logs, 7-day retention | Debugging without long-term storage. Message text is never logged. |
| **Amazon Bedrock** *(optional, off)* | `POST /explain` calls the Converse API (Nova Lite, APAC profile) with the rule-engine result as context | A simpler, conversational explanation for elders. Behind a CloudFormation parameter plus a frontend flag, and the IAM permission is only added when it's on. |
| **AWS SAM / CloudFormation** | `infra/template.yaml` defines everything; `scripts/deploy.sh` builds, deploys, uploads and smoke-tests | Reproducible, one-command deploy to **ap-south-1 (Mumbai)**, close to users |

**Cost:** everything is pay-per-use with no always-on servers. At hackathon scale it stays within Free-plan allowances.

## Key engineering decisions
1. **One detector, two runtimes.** `backend/src/detector.js` is a dependency-free module that runs in Lambda *and* in the browser. A unit test checks that the two copies are byte-identical. If the API is unreachable, the app falls back to on-device analysis, queues reports in localStorage and computes trends locally, so the live demo can't break.
2. **Explainable rules over a black box.** There are 16 weighted rules covering KYC, electricity, parcel, UPI collect, lottery, job/task, refund, digital arrest, investment, loan, OTP ask, bank-detail ask, APK/remote apps, personal numbers, advance fee and urgency. On top of those sit link forensics (shortener, IP, punycode, risky TLD, brand look-alike against an official-domain allow-list, .apk). Scoring takes the strongest signal at full weight, adds the others at 70%, and gives a bonus when three or more signals appear together. Negation handling stops genuine bank OTP SMS ("Do **not** share OTP") from being flagged.
3. **Privacy by design.** `/analyze` never stores or logs the text. `/reports` accepts only an enum type, a city (sanitised, 40 characters max), an enum channel and a score.
4. **Honest data.** The 40 seed reports are generated with a fixed seed, flagged `sample: true`, shown grey, and labelled "SAMPLE" in the UI. Every statistic in the app links to an official source (MHA/I4C, NCRB, DoT/PIB).

## Development process
1. **Research (day 1):** collected the patterns named in I4C / DoT advisories and Chakshu's categories, and verified the statistics from parliamentary answers and PIB releases.
2. **Detector first, test-driven:** wrote realistic scam and genuine messages, including real-style bank OTP and credit SMS and family chats, then tuned rules and weights until every scam case was flagged and every genuine case was "safe".
3. **Lambda handler + local dev server:** `scripts/dev-server.js` runs the *real* handler behind `/api` with a file-based store, so the full stack runs without AWS.
4. **Frontend:** vanilla JS (no build step, under 100 KB total), mobile-first, a Hindi/English dictionary, and large tap targets for elders.
5. **Infra as code:** SAM template checked with `cfn-lint` and `sam validate`, and `sam build` tested locally. One deploy script handles stack deploy, config injection, S3 sync, CloudFront invalidation (when CloudFront is on) and smoke tests. A `USE_CLOUDFRONT=false` fallback deploys the S3 static website instead.
6. **QA:** 23 automated tests (`npm test`) plus a Playwright happy-path script (`scripts/screenshots.py`) that checks a message, submits a report, verifies it shows on the map, switches to Hindi, and repeats with the API down (offline mode). The same script captures all screenshots.

## Testing summary
- `npm test`: 23/23 pass. These cover detector scam cases, false-positive guards, link analysis, handler routes and validation, the report → stats round-trip, the Bedrock-disabled path, and detector copy parity.
- UI happy path on a 390×844 mobile viewport passes online and offline with no JS errors.

## Limitations and next steps
- Rules can miss new scripts, and attackers adapt. Next: crowd-sourced rule updates from reports, and an optional ML/Bedrock classifier as a second opinion.
- Hindi + English only for now. Next: Kannada, Tamil, Telugu, Marathi, Bengali, and voice input.
- City input is free text. Next: a normalised city list or a geo lookup.
