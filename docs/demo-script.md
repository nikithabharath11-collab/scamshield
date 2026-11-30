# ScamShield Demo Script v2

**For:** Techfest IIT Bombay × AWS Campus to Cloud, Round 1
**Readers:** Nikitha Bharath (and Nanditha Bharath)
**Target length:** about 2:40 when read at a natural pace (380 words)
**Hard limit:** keep the finished video under 3:00
**Live app:** https://xdcqn1cta0.execute-api.ap-south-1.amazonaws.com/

Read as if you are talking to a friend. First person, plain words. Pause half a second at each numbered break. If you record one continuous file, those pauses help us line up the pictures. You can also send one voice note per segment.

A sourced statistic is in segment 1 (and a second in segment 11). Source, verified 30 Nov 2026: Press Information Bureau, 11 Feb 2026, citing the Ministry of Home Affairs / I4C in a Rajya Sabha reply ([PIB PRID 2226441](https://www.pib.gov.in/PressReleseDetailm.aspx?PRID=2226441)). In 2025, 24,02,579 financial-fraud complaints were reported on the National Cybercrime Reporting Portal, with losses of ₹22,495 crore. By 31 Dec 2025, quick reporting through CFCFRMS / 1930 had saved more than ₹8,189 crore in more than 23.61 lakh complaints. The spoken lines use rounded, easy-to-say figures: “more than twenty-four lakh” and “over twenty-two thousand crore”; “more than eight thousand crore.”

---

## 1. Intro and the problem
**On screen:** Title, then a fake KYC SMS. (~22 seconds)

I'm Nikitha, and with my sister Nanditha we built ScamShield. Indian families get messages like this every day: your account will be blocked, update your KYC now. In 2025 they reported more than twenty-four lakh financial frauds, with losses of over twenty-two thousand crore rupees, according to the Ministry of Home Affairs.

## 2. Who it's for
**On screen:** The live ScamShield home screen, in English. (~15 seconds)

Those hurt most are our parents, grandparents, and first-time smartphone users. They often can't tell if a message is real, or that 1930 exists. So we built a simple tool, in the language they already speak.

## 3. Live demo — KYC, verdict, highlights
**On screen:** Paste the KYC example, tap Check, show the verdict and highlighted words, tap one highlight. (~20 seconds)

Watch. I paste a KYC scam — your SBI account will be blocked today, with a fake link. I tap Check. In under a second: likely scam, with a clear risk score. The triggering words are highlighted. Tap one, and it tells you why — then what to do next.

## 4. Kannada and Tamil
**On screen:** Switch the language menu to Kannada and run the Kannada example; then Tamil. (~13 seconds)

One menu switches the app to Kannada or Tamil, along with Hindi and English. Here's a scam in Kannada, and another in Tamil — same clear verdict, in the language our families use.

## 5. UPI and phone lookup
**On screen:** Look up a UPI ID, then a phone number. (~16 seconds)

You can check a UPI ID or phone number against reports from other users. Only a scrambled code is stored, never the real ID, so it stays private. If others have reported it, you'll see that right away.

## 6. Screenshot check
**On screen:** Upload a screenshot of a scam SMS; the app reads it and checks it. (~9 seconds)

Can't copy the text from a chat? Just upload a screenshot. ScamShield reads the words and checks them the same way.

## 7. One-tap 1930 and cybercrime.gov.in
**On screen:** After a scam result, the Call 1930 and cybercrime.gov.in buttons, plus the ready-to-copy complaint. (~9 seconds)

If it's a scam, one tap calls 1930, and another opens cybercrime.gov.in. A ready-to-copy complaint means reporting takes seconds, not hours.

## 8. Simple mode and read-aloud
**On screen:** Tap the glasses button; bigger text appears; tap Read aloud. (~10 seconds)

For our grandparents, there's a simple mode: bigger text, higher contrast, and a button that reads the result out loud, slowly and clearly.

## 9. WhatsApp alert card
**On screen:** Generate the scam-alert card and show the WhatsApp share button. (~9 seconds)

And with one tap, you can share a scam-alert card on WhatsApp, so the whole family is warned before anyone clicks.

## 10. AWS architecture
**On screen:** Architecture card — S3, API Gateway, Lambda, DynamoDB, Free Tier, hashing. (~19 seconds)

ScamShield runs serverless on AWS in Mumbai, on the Free Tier. The website is on S3, served over HTTPS by API Gateway. Lambda runs the checks; reports go to DynamoDB. UPI IDs and phone numbers are hashed, so raw values never sit in our database.

## 11. Impact and next steps
**On screen:** Help page with 1930 and the official figures, then the closing card. (~18 seconds)

Reporting quickly through 1930 had already saved more than eight thousand crore rupees by the end of 2025, according to official data. Next, more Indian languages, and a way to warn a whole neighbourhood, not just one household. Pause, paste, protect. Thank you.

---

## Recording tips

1. Sit in a quiet room, hold the phone about 15–20 cm from your mouth, and speak a little slower than a normal chat — calm, clear, and warm, as if you are explaining it to your parents.
2. Pause for half a second at the end of each numbered segment (or send one voice note per segment). If a line trips you, pause and say that segment again; we will use the clean take.
3. You do not have to record if you would rather use an AI voice. We also prepared short voice samples and a full AI-narrated cut for you to compare.
