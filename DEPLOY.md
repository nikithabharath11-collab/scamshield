# Deploying ScamShield to AWS (ap-south-1 / Mumbai)

The whole stack is described in `infra/template.yaml` (AWS SAM) and deployed by **one command**.

## 0. One-time setup (~10 min)
1. **AWS account** on the Free plan. Do not turn on paid add-ons.
2. Install the tools:
   - AWS CLI v2: <https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html>
   - AWS SAM CLI: <https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html> (or `pip install aws-sam-cli`)
   - Node.js 20+ (only for running the tests)
3. Credentials: in the AWS console go to **IAM → Users → Create user**, e.g. `scamshield-deployer`. For a hackathon, attach `AdministratorAccess`; delete the user after the event. Then **Security credentials → Create access key (CLI)**, and run:
   ```bash
   aws configure          # paste key + secret, region: ap-south-1, output: json
   aws sts get-caller-identity   # should print your account id
   ```

## 1. Deploy (one command)
```bash
bash scripts/deploy.sh
```
The script:
1. runs the tests,
2. runs `sam build` and `sam deploy` to stack **`scamshield`** in **ap-south-1**, creating the DynamoDB table, Lambda, HTTP API, private S3 bucket, CloudFront distribution with OAC, and log group,
3. writes `config.js` with the real API URL,
4. uploads the frontend to S3 and invalidates CloudFront,
5. smoke-tests `/health` and `/analyze`, then prints the **live link** (`https://dxxxx.cloudfront.net`).

The first CloudFront deployment can take about 5–10 minutes to go live. Re-run the same command after any change.

Options:
```bash
STACK_NAME=scamshield-dev bash scripts/deploy.sh      # different stack name
ENABLE_BEDROCK=true bash scripts/deploy.sh            # turn on "Explain more (AI)"
```
Bedrock needs model access for **Amazon Nova Lite** (Bedrock console → Model access) in ap-south-1. The default model ID is the APAC cross-region profile `apac.amazon.nova-lite-v1:0`. Bedrock usage is billed, or comes out of Free-plan credits. Leave it off if unsure.

## 2. Verify
```bash
API=$(aws cloudformation describe-stacks --stack-name scamshield --region ap-south-1 --query "Stacks[0].Outputs[?OutputKey=='ApiUrl'].OutputValue" --output text)
curl $API/health
curl -X POST $API/analyze -H 'content-type: application/json' -d '{"text":"Your KYC will be blocked today, update at http://sbi-kyc.xyz"}'
curl $API/stats
curl "$API/lookup?id=9876543210"   # hashed report count for a phone/UPI ID
NO_REPORT=1 python scripts/e2e_upgrades.py "$API"   # 8 live UI checks (Playwright), no data written
```
Open the SiteUrl on your phone. The header chip should say **☁️ Cloud connected**.

## 3. Keep it up until 17 Dec, then clean up
Everything is serverless and on-demand, so idle cost is about ₹0. To remove it all afterwards:
```bash
aws s3 rm s3://$(aws cloudformation describe-stacks --stack-name scamshield --region ap-south-1 --query "Stacks[0].Outputs[?OutputKey=='SiteBucketName'].OutputValue" --output text) --recursive
sam delete --stack-name scamshield --region ap-south-1
```

## Troubleshooting
| Symptom | Fix |
|---|---|
| `AWS credentials not configured` | Run `aws configure`, then `aws sts get-caller-identity` |
| CloudFront URL shows AccessDenied for a few minutes | The distribution is still deploying, so wait 5–10 min |
| App says "Offline mode" on the live site | Check that `config.js` in the bucket has the right `apiBase`, and that `curl $API/health` works |
| `nodejs22.x` not supported by your SAM CLI | Upgrade the SAM CLI (`pip install -U aws-sam-cli`) |

### New account without CloudFront yet?
Brand-new AWS accounts can get `Your account must be verified before you can add new CloudFront resources`. Deploy with the fallback instead. It serves the frontend over **HTTPS through the same API Gateway HTTP API** (`GET /` and `GET /{proxy+}` go to the Lambda, which serves the files from the S3 bucket with a 60 s cache; the API routes are more specific and take priority. The deploy script bundles all scripts into `bundle.js`, so a page load needs only about 4 requests, which fits the 10-concurrent-Lambda limit of new accounts), so the app and API share one HTTPS origin:
```bash
USE_CLOUDFRONT=false bash scripts/deploy.sh
```
The live link is then the API URL itself, e.g. `https://<api-id>.execute-api.ap-south-1.amazonaws.com/`. Re-run without the variable once CloudFront is enabled to switch to the CloudFront URL.
