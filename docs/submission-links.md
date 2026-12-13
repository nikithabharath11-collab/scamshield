# Submission Links — ScamShield (स्कैमशील्ड)

![ScamShield submission cover sheet](diagrams/00-banner-submission-links.png)

Round 1 submission · everything a judge needs, on one page.

## Submission details

| Field | Value |
|---|---|
| Event | Campus to Cloud Hackathon sponsored by AWS · Techfest IIT Bombay |
| Team | SisOps |
| Team ID | **TM-6B0AB54DE66** |
| Project title | ScamShield (स्कैमशील्ड) |
| Team leader | Nikitha Bharath · AWS Builder Center alias: **nikithabharath11** · https://builder.aws.com/community/@nikithabharath11 |
| Team member | Nanditha Bharath · AWS Builder Center alias: **nandithabharath31** · https://builder.aws.com/community/@nandithabharath31 |
| Leader competition ID | AWS-4236025074F7 |

> **💡  The idea, in short**
>
> ScamShield is a free, no-login web app that helps Indian families check a suspicious SMS, WhatsApp message, link, UPI ID or screenshot in seconds. It returns a plain-language verdict in English, Hindi, Kannada or Tamil, highlights the words that triggered the result, and gives one-tap next steps to 1930, cybercrime.gov.in and Sanchar Saathi Chakshu. It is deployed on the AWS Free Tier in Mumbai and also works offline in the browser.

## Links

| Deliverable | Link | Notes |
|---|---|---|
| 🌐 Live prototype | https://5q8f69mp69.execute-api.ap-south-1.amazonaws.com/ | HTTPS · AWS ap-south-1 (Mumbai) · live through Demo Day, 17 Dec 2026 |
| 🎬 Demo video | https://drive.google.com/file/d/1kMb-RXf3IlDOzoTEb53AA-IGCTHp_2rv/view?usp=sharing | 2:50 (under 3 minutes); anyone with the link can view |
| 💻 Code repository | https://github.com/nikithabharath11-collab/scamshield/tree/cursor/scamshield-v4-dea4 | Public; README, SAM template, tests, docs and diagrams |
| 📁 Google Drive folder | https://drive.google.com/drive/folders/1_Ly7w8iTrELiIJLluge0enxgecvvG__4 | This submission pack |

## How to review in 3 minutes

![3-minute review path](diagrams/09-review-in-3-min.png)

1. **0:00 – 0:30 · Open the live app** (https://5q8f69mp69.execute-api.ap-south-1.amazonaws.com/) on a phone or laptop. Under *Try an example*, tap **KYC block**; the check runs straight away (or paste any message and tap **Check message**).
2. **0:30 – 1:15 · Read the verdict.** Expect 🚨 *Likely scam* with a 0–100 score. Tap a highlighted word to see why it was flagged, then scroll to *What to do now* and the one-tap **Call 1930** / **cybercrime.gov.in** buttons.
3. **1:15 – 1:45 · Try it as our users would.** Tap the **ಕನ್ನಡ ಉದಾಹರಣೆ** or **தமிழ் உதாரணம்** example and switch the language menu to match; turn on Simple mode and press 🔊 Read aloud. For contrast, the **Real OTP SMS** example comes back ✅ *Looks safe*.
4. **1:45 – 2:30 · Check the AWS build.** Open the **Build Summary**: the architecture, /analyze sequence, detection pipeline and privacy diagrams, plus the Free Tier cost table and test results.
5. **2:30 – 3:00 · See the why.** The **Idea Brief** covers the 2025 fraud numbers, a user journey, and how ScamShield compares with existing tools. The demo video and repo are there for depth.

## What’s in this folder

| Item | What it is |
|---|---|
| Submission Links | This cover sheet |
| Idea Brief | Problem (2025 data), who it’s for, user journey, how it works, features, comparison, impact, roadmap |
| Build Summary | AWS architecture, services and why, request flow, detection pipeline, privacy design, cost, testing, timeline |
| Demo Script | The narration script for the v2 demo video |
| ScamShield demo v2 (final).mp4 | The demo video (2:50) |
| Screenshots / Diagrams | App screenshots and the diagrams used in these documents |
| Archive (old versions) | Earlier drafts and superseded video uploads; kept for the record and not part of the submission |

> **📝  Notes for judges**
>
> Verdicts are guidance, not a guarantee; the app always points to 1930, cybercrime.gov.in and Chakshu.
>
> The scam map ships with 40 synthetic reports, labelled SAMPLE and shown in grey; real reports are red.
>
> Message text is analysed in memory and never stored or logged. There is no login.
