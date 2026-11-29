# Idea Brief — ScamShield (स्कैमशील्ड)
**Team:** SisOps · **Event:** Techfest IIT Bombay × AWS, Campus to Cloud, Round 1

## 1. Problem
Every Indian phone gets messages like these:
> *"Dear consumer, your electricity will be disconnected tonight at 9:30 pm. Call our officer 98xxxxxxx."*
> *"Your SBI KYC has expired, your account will be blocked today. Update: sbi-kyc-update.xyz"*
> *"This is CBI. A parcel with drugs in your name was seized. You are under digital arrest."*

The scale is large and growing:
- **₹22,845.73 crore** lost by citizens to cyber fraud in 2024, up from ₹7,465.18 crore in 2023, about 3× in a year. The same year saw **19.18 lakh** financial-fraud complaints on NCRP and **36.4 lakh** financial-fraud incidents across NCRP + CFCFRMS. *(MHA / I4C, Lok Sabha Unstarred Q.344, 22 Jul 2025)*
- **1,23,672 "digital arrest" incidents** in 2024 with **₹1,935.51 crore** defrauded, up from 39,925 incidents in 2022. *(MHA, Rajya Sabha Unstarred Q.1505, 12 Mar 2025)*
- NCRB *Crime in India 2024*: **1,01,928** cybercrime FIRs, **+17.9%** over 2023. **72.6%** of them had fraud as the motive. *(NCRB, released 6 May 2026)*
- Speed matters. Quick reporting through 1930 / CFCFRMS has saved **₹5,489 crore** across **17.82 lakh** complaints *(MHA, Jul 2025)*, and **7.7 lakh** citizen reports on Sanchar Saathi Chakshu led to **39.43 lakh** fraudulent connections being cut *(DoT / PIB, 5 Feb 2026)*.

**The gap:** people don't know in the moment whether a message is fake, and they don't know that 1930 and Chakshu exist. Most warnings are in English and come as long advisories.

## 2. Who it's for
- **First-time and older smartphone users** in Tier-2/3 India and their families: parents and grandparents getting "bijli", "KYC" and "digital arrest" messages.
- **Students and young earners** targeted by "part-time task jobs" and fake trading groups.
- **The tech-savvy child** who wants to protect parents. Family mode gives them ready-to-send WhatsApp warnings in Hindi and English.

## 3. How it works
1. **Paste** any SMS, WhatsApp text, link or UPI ID. No login, no app install, works on any phone browser.
2. **Rule-based detector** (AWS Lambda) checks 16 scam patterns drawn from I4C / DoT advisories, plus link forensics: shorteners, raw IPs, punycode, risky TLDs and **brand look-alikes** like `sbi-kyc-update.xyz` against official domains. Each signal carries a weight, which gives a **0–100 risk score**.
3. **Verdict in plain language:** 🚨 Likely scam / ⚠️ Suspicious / ✅ Looks safe. Each reason is shown in Hindi or English **together with the exact words that triggered it**, so the result can be explained rather than taken on trust.
4. **What to do now**, tailored to the scam: don't click or call, never share OTP/PIN, *receiving money never needs a PIN*, call **1930**, file on **cybercrime.gov.in**, report the number on **Sanchar Saathi → Chakshu**.
5. **Report anonymously** (only scam type, city and channel) to **DynamoDB**. This feeds a live **Scam map / trends by city**, so a student in Bengaluru can see that "electricity disconnection" scams are rising locally. *(The map ships with 40 clearly-labelled SAMPLE reports so it's not empty on day one.)*
6. **Family mode:** one tap shares a bilingual warning card on WhatsApp.
7. **Works offline.** The same detector runs in the browser if the network or API fails, so it still helps on patchy 2G/4G.
8. *(Optional, off by default)* **"Explain more"** uses Amazon Bedrock to give an even simpler conversational explanation.

## 4. Why it's innovative
- **Transparent, not a black box.** Every verdict shows why. That builds trust with elders and makes them better at spotting scams themselves.
- **Built for India:** UPI collect and "PIN to receive" tricks, KYC/PAN, DISCOM bills, India Post parcels, CBI/TRAI digital arrest, Telegram task jobs, Hinglish and Hindi phrasing.
- **Connects detection to action:** it routes the user straight to 1930, NCRP and Chakshu, the official systems that actually freeze money and cut numbers.
- **Community signal:** anonymous city-level trends turn individual reports into a local early warning.
- **Privacy by design:** message text is never stored, and there is no login.

## 5. Impact
- **Prevention at the moment of decision.** The cheapest fraud to fight is the one that never happens. A 5-second check before clicking or calling breaks the scam's urgency script.
- **Faster reporting.** Every "Likely scam" result shows 1930 and Chakshu. Official data shows quick reporting is what recovers money: ₹5,489 crore saved so far.
- **Reach.** Free, no install, Hindi + English, works offline, and shareable on WhatsApp, the channel these scams spread on.
- **Scalable for almost nothing.** Serverless on AWS, so cost tracks usage and idle cost is about ₹0. The design handles a viral spike with no ops work.

## 6. Roadmap
More languages (Kannada, Tamil, Telugu, Marathi, Bengali), voice input for low-literacy users, a WhatsApp chatbot front-end, screenshot OCR with Amazon Textract, and partnering with colleges and RWAs for awareness drives.

---
*Sources: sansad.in Lok Sabha Q.344 (22 Jul 2025) · Rajya Sabha Q.1505 (12 Mar 2025) / PIB 27 Nov 2024 · NCRB Crime in India 2024 (via The Hindu, 7 May 2026) · PIB / DoT 5 Feb 2026 (Chakshu) · sancharsaathi.gov.in · cybercrime.gov.in. Full links are in README.md.*
