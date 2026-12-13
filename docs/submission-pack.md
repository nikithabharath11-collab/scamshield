# ScamShield — Campus to Cloud Round 1 submission pack

**Team:** SisOps · **Project:** ScamShield (स्कैमशील्ड)  
**Event:** Techfest IIT Bombay × AWS, Campus to Cloud Hackathon, Round 1  
**Prepared:** 30 November 2026 (Asia/Calcutta)  
**Status:** Ready to paste. **Do not submit on techfest.org until Nikitha, as team leader, explicitly says to submit.**

This pack is written to the official Round 1 format checked on 30 November 2026 from:

- Official Problem Statement PDF: [Campus to Cloud Hackathon sponsored by AWS](https://techfest.org/media/compiProbStatement/Campus_to_Cloud_Hackathon_sponsored_by_AWS.docx_2_compressed.pdf)
- Competition page and API: [techfest.org/competitions/aws](https://techfest.org/competitions/aws) and `https://techfest.org/api/compis/aws/`
- Portal frontend (`Submission Link` modal on the competition page)

---

## 1. How the official website form actually works

The Techfest portal does **not** have separate text boxes for problem statement, solution, AWS services, Bharat Impact, or innovation. Those topics are judging criteria and Drive-folder documents, not website fields.

Verified from the live competition record (`compi_id`: `aws`, round 1, `submission_form`: `null`, `theme`: none):

| Portal control | Official label (verified) | What to enter |
|---|---|---|
| Button on the competition dashboard | **Submission Link** (becomes **Update Submission** after the first save) | Opens the submit modal |
| URL field in the modal | **Submission URL** | The **Google Drive folder** link, not the app URL and not the video file |
| Helper text (verified) | “Paste the link to your submission. You can update it any time before the deadline.” | — |
| Theme | Official field exists in the modal **only if the round has themes**. Campus to Cloud has **no themes**, so this field should not appear. | Leave unused |

The official PDF says, verbatim:

> All the above deliverables must be submitted together in a single Google Drive folder. The folder must contain the required documents, the working prototype URL, the code repository link, and the demo video. Teams must paste the Google Drive folder link in the ‘Submission Link’ field for evaluation.

Only the **team leader** may submit. The entry can be updated until the deadline.

**Deadline:** the public page and the official PDF both say **30 November 2026, 11:59 PM IST**. Treat that as binding. (The API stores the round deadline as `2026-11-30T23:59:07Z`, which would be 5:29 AM IST on 1 December; do not rely on that later stamp.)

**Word / character limits:** none are stated for the idea brief, the build summary, or any text deliverable in the official PDF, the public FAQ, or the portal form. The only hard limits found are: demo video **under 3 minutes**; prototype URL must stay live **through Demo Day (17 December 2026)**; AWS **Free Tier** only. Short pastes below are about 110–250 words so they would still fit a 250-word cap if one is added later. The official Idea Brief paste is 377 words. The full `docs/idea-brief.md` and `docs/build-summary.md` can still go in the Drive folder, because no official length cap was published.

---

## 2. What must be inside the Google Drive folder

Official required deliverables (PDF + FAQ):

1. Live working prototype URL, accessible through 17 December 2026
2. Idea brief — “the problem, who it's for, how your solution works, and its impact”
3. Build summary — “the AWS services you used, and why” (the same PDF also says “outlining the development process”)
4. Code repository (a **public** repo is encouraged)
5. Demo video **under 3 minutes** (problem, who it helps, how it works, impact, and why people should care)

The PDF “Get started” Step 4 also says: “you will need to paste your **Builder Center alias**, your **idea** and your **live project URL** in the submission link.” The website only accepts one URL, so put the aliases, a short idea paragraph, and the live URL in a **cover / links document inside the folder**.

The public folder already used for this is:

`https://drive.google.com/drive/folders/1_Ly7w8iTrELiIJLluge0enxgecvvG__4`

Anyone-with-the-link can view. Before submitting, confirm the folder still holds the current Idea Brief, Build Summary, Submission Links / cover sheet, and the **v2 demo video** (not the OLD v1 file). The idea-brief file in the repo still cites 2024 I4C figures; prefer the 2025 PIB figures in the texts below if you update that Drive doc.

---

## 3. The one field to paste on techfest.org

Copy this into **Submission URL** (button: **Submission Link**). Official field name: verified.

```
https://drive.google.com/drive/folders/1_Ly7w8iTrELiIJLluge0enxgecvvG__4
```

Do not paste the app URL or the video file URL into this box. Those belong *inside* the folder (cover sheet + video file).

---

## 4. Team and identity fields

These appear on registration / Team Management, not on the Round 1 submit modal. Use the same values on the Drive cover sheet. **Team ID** (portal label **Team ID**) is TM-6B0AB54DE66; the leader's competition ID is AWS-4236025074F7.

| Field | Official name verified? | Paste value |
|---|---|---|
| Team name | Likely `team_name` on the portal; public label not independently confirmed beyond “team name” in results tables | SisOps |
| Team ID | **Yes** — portal label **Team ID** | TM-6B0AB54DE66 |
| Leader competition ID | Shown on the leader's Techfest profile | AWS-4236025074F7 |
| Team leader | Portal uses “Leader” on the member list. Exact registration-form label not independently confirmed | Nikitha Bharath |
| Team member | Exact form label not independently confirmed | Nanditha Bharath |
| Institution / college | Exact form label not independently confirmed | *[use the college name already on the registration, first-year B.Tech CSE]* |
| AWS Builder Center alias (leader) | Named in the official PDF Step 4, not a separate website field | nikithabharath11 |
| AWS Builder Center alias (member) | Same as above | nandithabharath31 |

---

## 5. Cover sheet / “Submission Links” document (paste into the Drive doc)

The official PDF wants the folder to contain the prototype URL, the repo link, the demo video, the idea, and Builder Center aliases. Paste the block below into the existing Submission Links Google Doc so judges opening the folder see everything on one page.

```
Campus to Cloud Hackathon sponsored by AWS — Round 1 submission
Team: SisOps
Project title: ScamShield (स्कैमशील्ड)
Team leader: Nikitha Bharath  ·  AWS Builder Center alias: nikithabharath11
Team member: Nanditha Bharath  ·  AWS Builder Center alias: nandithabharath31
Team ID: TM-6B0AB54DE66
Leader competition ID: AWS-4236025074F7

Live prototype URL (HTTPS, AWS ap-south-1, stays up through Demo Day 17 Dec 2026):
https://5q8f69mp69.execute-api.ap-south-1.amazonaws.com/

Demo video (2:50, under 3 minutes; anyone with the link can view in Chrome):
https://drive.google.com/file/d/1kMb-RXf3IlDOzoTEb53AA-IGCTHp_2rv/view?usp=sharing

Code repository (public):
https://github.com/nikithabharath11-collab/scamshield/tree/cursor/scamshield-v4-dea4

Google Drive folder (this submission pack):
https://drive.google.com/drive/folders/1_Ly7w8iTrELiIJLluge0enxgecvvG__4

Idea (short):
ScamShield is a free, no-login web app that helps Indian families check a suspicious SMS, WhatsApp message, link, UPI ID or screenshot in seconds. It returns a plain-language verdict in English, Hindi, Kannada or Tamil, highlights the words that triggered the result, and gives one-tap next steps to 1930, cybercrime.gov.in and Sanchar Saathi Chakshu. It is deployed on the AWS Free Tier in Mumbai and also works offline in the browser.
```

---

## 6. Ready-to-paste texts (Drive documents and judging criteria)

None of the headings below is a field on the techfest.org submit form, except where noted. They match official deliverables or official evaluation criteria. Every word count is for the paste block only.

### Project title

- Official name: **not verified** as a website field. Use it as the document title and on the cover sheet.
- Word limit: none published.

```
ScamShield (स्कैमशील्ड)
```

### Problem statement

- Official name: the PDF’s Idea Brief must cover “the problem”. The competition’s own problem statement is a prompt, not a form box. **Exact field name not verified** (not on the submit modal).
- Word limit: none published. This paste is **192 words**.

```
In 2025, Indian citizens filed 24,02,579 financial-fraud complaints on the National Cybercrime Reporting Portal, with ₹22,495 crore in reported losses (PIB, 11 February 2026, PRID 2226441; MHA / I4C Rajya Sabha reply). By 31 December 2025, CFCFRMS had helped save more than ₹8,189 crore across 23.61 lakh complaints — but only when people recognise the scam in time and report it.

The everyday problem is more urgent than those totals. Parents, first-time smartphone users and young earners still receive messages such as “your electricity will be cut tonight”, “your SBI KYC has expired”, or a “digital arrest” call from someone posing as the CBI. In that moment most people cannot tell a fake from a genuine notice. The text is often in English, and many do not know that 1930, cybercrime.gov.in and Sanchar Saathi Chakshu exist. Official advisories are long and often arrive after the money has already moved.

ScamShield is built for that five-second decision: a free check, in the languages Indian families actually use, that explains why a message looks unsafe and routes the user straight to the official channels that can freeze a payment or cut a fraudulent number.
```

### Solution summary

- Official name: the PDF calls this the “proposed solution” / “how your solution works”. **Exact field name not verified.**
- Word limit: none published. This paste is **214 words**.

```
ScamShield is a free, mobile-first web app. Anyone pastes an SMS, WhatsApp text, link or UPI ID, or uploads a screenshot, and in seconds gets a plain-language verdict — Likely scam, Suspicious, or Looks safe — in English, Hindi, Kannada or Tamil. A rule-based detector running on AWS Lambda checks 16 India-specific scam patterns drawn from I4C and DoT advisories, plus link forensics (shorteners, raw IPs, punycode, risky TLDs and brand look-alikes such as sbi-kyc-update.xyz). Each reason is shown with the exact words that triggered it, a 0–100 risk score, and clear next steps: do not click or share an OTP, call 1930, file on cybercrime.gov.in, and report the number on Sanchar Saathi Chakshu, all one tap away.

Users can look up whether a UPI ID or phone number has already been reported (stored only as a salted HMAC-SHA256 hash, never in raw form), share a bilingual WhatsApp warning card with family, use a large-type Simple mode with read-aloud for elders, and file an anonymous report that feeds a city-level scam map. The same detector also runs in the browser, so the app still works offline on patchy 2G or 4G. There is no login, and message text is never stored.

The live prototype is on the AWS Free Tier in ap-south-1 (Mumbai): https://5q8f69mp69.execute-api.ap-south-1.amazonaws.com/
```

### Idea brief (full, official deliverable)

- Official name: **Idea Brief** (verified in the PDF and FAQ). Not a website text box — a document in the Drive folder.
- Word limit: none published. Structure follows the PDF: problem, who it is for, how it works, impact. **377 words.**

```
Idea Brief — ScamShield (स्कैमशील्ड)
Team SisOps · Techfest IIT Bombay × AWS, Campus to Cloud, Round 1

1. The problem
In 2025, 24,02,579 financial-fraud complaints were filed on NCRP, with ₹22,495 crore reported lost. CFCFRMS had saved more than ₹8,189 crore by 31 December 2025 across 23.61 lakh complaints (PIB, 11 February 2026, PRID 2226441; MHA / I4C). Those recoveries only happen when a person recognises the scam and reports it quickly. In the moment, a parent or first-time smartphone user facing a “KYC expired”, “electricity will be cut tonight”, or “digital arrest” message often cannot tell fake from genuine, may not read English advisories, and does not know that 1930 and Chakshu exist.

2. Who it is for
First-time and older smartphone users in Tier-2 and Tier-3 India, and the children who want to protect them; students and young earners targeted by fake task jobs and trading groups; any Indian phone user who needs a five-second check before clicking, paying, or calling back.

3. How the solution works
Paste an SMS, WhatsApp text, link or UPI ID, or upload a screenshot. A rule-based detector on AWS Lambda scores 16 India-specific patterns (UPI collect and “PIN to receive”, KYC/PAN, DISCOM bills, India Post parcels, CBI/TRAI digital arrest, Telegram task jobs, Hinglish and regional phrasing) plus link forensics. The user sees a verdict in English, Hindi, Kannada or Tamil, the trigger words highlighted, a 0–100 score, and one-tap actions: 1930, cybercrime.gov.in, and Sanchar Saathi Chakshu. Optional tools include hashed UPI/phone lookup, a bilingual WhatsApp alert card, Simple mode with read-aloud, anonymous city-level reports, and a fully offline in-browser fallback. No login. Message text is never stored.

4. Impact
The cheapest fraud to fight is the one that never happens. A transparent check breaks the urgency script before money moves, and every “Likely scam” result points to the official systems that already freeze payments and cut numbers. The app is free, works on any phone browser, speaks four Indian languages, and stays usable on patchy networks because the detector also runs on the device. It is deployed on the AWS Free Tier in Mumbai, so cost stays near zero at rest and can absorb a spike without new servers.

Live prototype: https://5q8f69mp69.execute-api.ap-south-1.amazonaws.com/
Demo video (2:50): https://drive.google.com/file/d/1kMb-RXf3IlDOzoTEb53AA-IGCTHp_2rv/view?usp=sharing
Code: https://github.com/nikithabharath11-collab/scamshield/tree/cursor/scamshield-v4-dea4
```

### AWS services used / Build summary (short paste)

- Official name: **Build Summary** (verified in the PDF and FAQ). The FAQ: “a build summary explaining the AWS services used and why they were chosen.” **Exact website field name not verified** — this is a Drive document.
- Word limit: none published. This short paste is **250 words**. The longer development-process write-up is already in `docs/build-summary.md` and the Build Summary Google Doc; include that file in the folder as well.

```
ScamShield is deployed on the AWS Free Tier in ap-south-1 (Mumbai). The live HTTPS URL is an Amazon API Gateway HTTP API. GET / and GET /{proxy+} invoke AWS Lambda, which serves the static frontend from Amazon S3; /health, /analyze, /reports, /stats and /lookup use the same Lambda with Amazon DynamoDB. Amazon CloudFront is defined in the SAM template but is waiting on account verification, so the app is already public over API Gateway HTTPS rather than a blocked CDN.

We chose these services so a student team can stay on the Free Tier with no always-on servers:
- Amazon S3 — cheapest static hosting for the HTML/CSS/JS app (no build step).
- Amazon API Gateway (HTTP API) — about 70% cheaper than a REST API, with CORS and throttling (10 rps, burst 20) to protect the Free plan.
- AWS Lambda (Node.js 22, arm64) — pay-per-request; one function holds every route; the detector has no npm dependencies.
- Amazon DynamoDB (on-demand) — anonymous reports and hashed UPI/phone counters (HMAC-SHA256 only, never raw IDs), newest-first queries, TTL of 180 days.
- Amazon CloudWatch Logs — errors only, 7-day retention; message text is never logged.
- Amazon Bedrock — optional “explain more” for elders; off by default so it adds no cost.
- AWS SAM / CloudFormation — one-command, reproducible deploy to Mumbai, close to users.

Idle cost is effectively ₹0. The same detector also runs in the browser, so a network or Lambda issue does not take the demo down.
```

### Bharat Impact (evaluation criterion, 30%)

- Official name: **Bharat Impact** is a verified **evaluation criterion** (official PDF, weight 30%: “How real is the problem, and how well does the solution serve Indian users?”). It is **not** a website form field.
- Word limit: none published. This paste is **197 words**.

```
The problem is documented at national scale and felt in ordinary Indian homes. In 2025 alone, NCRP recorded 24.03 lakh financial-fraud complaints and ₹22,495 crore in reported losses, while CFCFRMS saved more than ₹8,189 crore when people reported in time (PIB, 11 February 2026, PRID 2226441). ScamShield is built for the users who face those messages first: parents and first-time smartphone users in Tier-2 and Tier-3 cities, and the family members who try to protect them.

The product is India-specific, not a generic phishing checker. It understands UPI collect requests and the “PIN to receive money” lie, KYC and PAN scams, DISCOM bill threats, India Post parcel lures, CBI and TRAI digital-arrest scripts, and Telegram task-job fraud, including Hinglish and wording in Hindi, Kannada and Tamil. Every likely-scam result points to the official Indian response path — 1930, cybercrime.gov.in and Sanchar Saathi Chakshu — instead of inventing a private reporting channel. There is no app install and no login, the interface has a large-type Simple mode with read-aloud, and the detector still works offline on patchy 2G and 4G. That is how a working AWS prototype can serve Indian users in the five seconds that actually matter.
```

### Innovation (evaluation criterion, 25%)

- Official name: **Innovation** is a verified **evaluation criterion** (official PDF, weight 25%: “How fresh is the idea or the approach?”). It is **not** a website form field.
- Word limit: none published. This paste is **186 words**.

```
Most scam warnings in India are English advisories, blocked-number lists, or black-box “AI detectors” that give a yes/no answer and no next step. ScamShield’s approach is different on four counts.

First, every verdict is explainable: the user sees the exact words and links that triggered the score, so an elder can trust the result and learn the pattern. Second, the rules and languages are built for Indian fraud, not ported from Western phishing lists — UPI, KYC, DISCOM, digital arrest, Hinglish, Hindi, Kannada and Tamil. Third, detection is wired to action: one tap starts a 1930 call, opens the national cybercrime portal, copies a pre-filled complaint, or sends a bilingual WhatsApp warning card a child can share with a parent. Reported UPI IDs and numbers are looked up from community counts without ever storing the raw identifier (only a salted HMAC-SHA256). Fourth, the same detector runs in Lambda and, byte-identical, in the browser, so the app keeps working offline and the live demo cannot fail because of a network blip. Optional screenshot OCR and read-aloud also run on the device, so they add no AWS cost.
```

### Working AWS Build (evaluation criterion, 25%)

- Official name: **Working AWS Build** (verified criterion, 25%: “Is it live on AWS, does it work, and are the AWS services used well?”). Not a website field.
- Word limit: none published. This paste is **112 words**.

```
The prototype is live now at https://5q8f69mp69.execute-api.ap-south-1.amazonaws.com/ on the AWS Free Tier in ap-south-1 (Mumbai). The stack is Amazon S3, Amazon API Gateway HTTP API, AWS Lambda (Node.js, arm64) and Amazon DynamoDB, described as infrastructure as code in AWS SAM, with CloudWatch error logs and Amazon Bedrock behind a flag that stays off. CloudFront is already in the template and will replace the API Gateway front door once account verification completes; the HTTPS app is already publicly reachable without it. 87/87 automated tests and eight Playwright checks pass against the live site, including Kannada and Tamil flows, lookup, OCR, Simple mode, and the offline fallback. Message text is never stored or logged.
```

### Demo & Storytelling (evaluation criterion, 20%)

- Official name: **Demo & Storytelling** (verified criterion, 20%: “How clearly does the team show who it helps and how?”). Not a website field.
- The official deliverable is the **demo video under 3 minutes**. Paste the link, not a paragraph, unless a judge asks.

```
https://drive.google.com/file/d/1kMb-RXf3IlDOzoTEb53AA-IGCTHp_2rv/view?usp=sharing
```

Title of the file in Drive: ScamShield demo v2 (final).mp4 · Runtime: 2 minutes 50 seconds · Public: anyone with the link can view; verified in a logged-out Chrome session with an in-page player (no “Open with” / “No preview available” wall).

---

## 7. Links to paste (official deliverables)

| Deliverable | Official name verified? | Paste value |
|---|---|---|
| Live prototype / working project URL | **Yes** — PDF: “Live Prototype”; FAQ: “live working prototype URL” | `https://5q8f69mp69.execute-api.ap-south-1.amazonaws.com/` |
| Demo video | **Yes** — PDF/FAQ: “demo video” under 3 minutes | `https://drive.google.com/file/d/1kMb-RXf3IlDOzoTEb53AA-IGCTHp_2rv/view?usp=sharing` |
| Code repository | **Yes** — PDF/FAQ: “code repository”; public repo encouraged | `https://github.com/nikithabharath11-collab/scamshield/tree/cursor/scamshield-v4-dea4` |
| Google Drive folder | **Yes** — PDF: paste this in the ‘Submission Link’ field | `https://drive.google.com/drive/folders/1_Ly7w8iTrELiIJLluge0enxgecvvG__4` |
| Submission URL (the only portal box) | **Yes** — portal label **Submission URL** | Same Drive folder URL as the row above |

---

## 8. Checklist before the team leader submits

1. Logged in on [techfest.org/competitions/aws](https://techfest.org/competitions/aws) as **Nikitha Bharath**, the team leader.
2. Team ID copied onto the Drive cover sheet.
3. Drive folder is still “anyone with the link can view”, and contains the current Idea Brief, Build Summary, cover / Submission Links doc, and the v2 demo video (file id `1kMb-RXf3IlDOzoTEb53AA-IGCTHp_2rv`). Do not point judges at the OLD v1 video or the failed `application/mp4` upload.
4. Open the prototype and the video once in a logged-out Chrome window.
5. Paste **only** the Drive folder URL into **Submission URL**.
6. Stop. Do not press submit until Nikitha explicitly says to submit.

Contact on the official page if a portal doubt must be filed: siddhi@techfest.org, Siddhi Jain, 8349034485. The official rule is that competition queries go through the portal Doubt section, not email.
