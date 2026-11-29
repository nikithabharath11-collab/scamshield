# Demo Video Script — ScamShield (target 2:45, hard limit < 3:00)

**Setup:** phone-sized browser window (or a real phone screen recording) on the live CloudFront URL. Keep the AWS console open in a second tab showing the DynamoDB table and the Lambda function. Read the voiceover at a calm pace.

| Time | On screen | Voiceover |
|---|---|---|
| **0:00–0:20** · Hook | Show the electricity-disconnection SMS on a phone | "My mother got this message: 'Your electricity will be cut tonight at 9:30, call our officer.' It's fake. Messages like this are why Indians lost **₹22,845 crore** to cyber fraud in 2024, three times more than the year before, according to the Ministry of Home Affairs." |
| **0:20–0:35** · Who | ScamShield home screen | "The people targeted are our parents, grandparents and first-time smartphone users. They don't know in the moment whether a message is real, or that the 1930 helpline exists. So we built **ScamShield**." |
| **0:35–1:10** · Live demo 1 | Paste the electricity SMS → **Check message** → red "Likely scam", 71/100 | "Just paste the message. In under a second, a Lambda function on AWS runs 16 scam rules. Likely scam, 71 out of 100. And it shows *why*: the electricity-cut threat, a personal number to call, panic urgency. Each reason shows the exact words that triggered it. Then it tells you what to do: don't call, never share OTP, and if you lost money, call 1930." |
| **1:10–1:30** · Live demo 2 | Tap **KYC block** example → look-alike link signal. Then tap **Real OTP SMS** → green "Looks safe" | "Links are checked too. This one *looks* like SBI but it's `sbi-kyc-update.xyz`, a look-alike. And a genuine bank OTP message correctly shows as safe, so it doesn't cry wolf." |
| **1:30–1:45** · Hindi | Tap **हिंदी** → digital-arrest example | "One tap switches everything to Hindi. Here's a 'digital arrest' call script. Police and CBI never arrest anyone on a video call. There were 1.2 lakh such cases in 2024." |
| **1:45–2:05** · Report + map | **Report this scam** → Bengaluru → submit → **Scam map** tab, red Bengaluru bubble | "Users can report anonymously. We store only the scam type and city, never the message, in DynamoDB. That feeds a live scam map by city. The grey bubbles are clearly-labelled sample data, and the red one is the report we just made." |
| **2:05–2:20** · Family mode | **Family** tab → **Share on WhatsApp** | "Family mode: one tap sends a simple Hindi-English warning to the family WhatsApp group, where these scams actually spread." |
| **2:20–2:35** · AWS + offline | Quick cut to the architecture diagram from the README / AWS console. Then show the "Offline mode" chip | "It's fully serverless on AWS in Mumbai: CloudFront and S3 for the app, API Gateway, Lambda and DynamoDB for the backend, all deployed with one SAM command. And if the network drops, the same detector runs right on the phone, so it keeps working." |
| **2:35–2:50** · Impact / why care | Help screen: 1930 button and facts | "Official data shows reporting fast through 1930 has already saved ₹5,489 crore. ScamShield puts that one step away at the exact moment someone is about to click. Pause, paste, protect. Thank you." |

## Recording checklist
- [ ] Clear `localStorage` first so the map shows "1 real" after the live report
- [ ] Zoom the browser to 110–125% so text is readable on video
- [ ] Record at 1080p. Upload to YouTube or Drive as **Public / Anyone with the link**, and check the link works in an incognito window
- [ ] Final length under 3:00
