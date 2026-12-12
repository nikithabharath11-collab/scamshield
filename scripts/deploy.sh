#!/usr/bin/env bash
# One-command deploy of ScamShield to AWS (ap-south-1).
#   Prereqs: AWS CLI v2 + AWS SAM CLI installed, credentials configured (aws configure / SSO), Node 20+.
#   Usage:   bash scripts/deploy.sh                 # Bedrock off (default)
#            ENABLE_BEDROCK=true bash scripts/deploy.sh
set -euo pipefail
cd "$(dirname "$0")/.."

STACK="${STACK_NAME:-scamshield}"
REGION="${AWS_REGION:-ap-south-1}"
ENABLE_BEDROCK="${ENABLE_BEDROCK:-false}"
USE_CLOUDFRONT="${USE_CLOUDFRONT:-true}"   # set false if CloudFront is not yet enabled on a new account

for bin in aws sam node; do command -v "$bin" >/dev/null || { echo "❌ '$bin' not found — see DEPLOY.md"; exit 1; }; done
aws sts get-caller-identity --region "$REGION" >/dev/null || { echo "❌ AWS credentials not configured (run: aws configure)"; exit 1; }

echo "▶ 1/5 Tests"
npm run --silent sync
npm test --silent

echo "▶ 2/5 Build + deploy backend & infra (stack: $STACK, region: $REGION, bedrock: $ENABLE_BEDROCK)"
sam build --template-file infra/template.yaml --build-dir .aws-sam/build
sam deploy --template-file .aws-sam/build/template.yaml --stack-name "$STACK" --region "$REGION" \
  --resolve-s3 --capabilities CAPABILITY_IAM --no-confirm-changeset --no-fail-on-empty-changeset \
  --parameter-overrides "EnableBedrock=$ENABLE_BEDROCK" "UseCloudFront=$USE_CLOUDFRONT"

out() { aws cloudformation describe-stacks --stack-name "$STACK" --region "$REGION" --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text; }
API_URL="$(out ApiUrl)"; SITE_URL="$(out SiteUrl)"; BUCKET="$(out SiteBucketName)"; DIST="$(out DistributionId)"

echo "▶ 3/5 Prepare frontend with API URL $API_URL"
STAGE="$(mktemp -d)"
cp -R frontend/. "$STAGE/"
cat > "$STAGE/config.js" <<CFG
window.SS_CONFIG = { apiBase: "$API_URL", explainEnabled: $ENABLE_BEDROCK };
CFG
# Bundle all <script src> files into one (fewer requests: new AWS accounts allow only 10 concurrent Lambdas,
# and without CloudFront every static file is served through the function).
node -e '
const fs = require("fs"), path = require("path"), dir = process.argv[1];
let html = fs.readFileSync(path.join(dir, "index.html"), "utf8");
const srcs = [...html.matchAll(/<script src="([^"]+)"><\/script>/g)].map((m) => m[1]);
const code = srcs.map((s) => "/* " + s + " */\n" + fs.readFileSync(path.join(dir, s), "utf8")).join("\n;\n");
const v = require("crypto").createHash("sha1").update(code).digest("hex").slice(0, 10);
fs.writeFileSync(path.join(dir, "bundle.js"), code);
let first = true;
html = html.replace(/\s*<script src="[^"]+"><\/script>/g, () => first ? (first = false, "\n  <script src=\"bundle.js?v=" + v + "\"></script>") : "");
html = html.replace("styles.css", "styles.css?v=" + v);
fs.writeFileSync(path.join(dir, "index.html"), html);
console.log("bundled", srcs.length, "scripts -> bundle.js?v=" + v);
' "$STAGE"

ORIGIN="${SITE_URL%/}"
cat > "$STAGE/robots.txt" <<EOF
User-agent: *
Allow: /

Sitemap: ${ORIGIN}/sitemap.xml
EOF
cat > "$STAGE/sitemap.xml" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>${ORIGIN}/</loc></url>
</urlset>
EOF
node -e 'const fs=require("fs"); const [html, origin, map]=process.argv.slice(1); for (const p of [html, map]) fs.writeFileSync(p, fs.readFileSync(p,"utf8").replaceAll("__CANONICAL__", origin));' "$STAGE/index.html" "$ORIGIN/" "$STAGE/sitemap.xml"

echo "▶ 4/5 Upload to s3://$BUCKET and invalidate CloudFront"
aws s3 sync "$STAGE/" "s3://$BUCKET/" --delete --region "$REGION" --cache-control "public,max-age=300" \
  --exclude "sw.js" --exclude "manifest.json"
aws s3 cp "$STAGE/manifest.json" "s3://$BUCKET/manifest.json" --region "$REGION" \
  --content-type "application/manifest+json" --cache-control "public,max-age=300"
aws s3 cp "$STAGE/sw.js" "s3://$BUCKET/sw.js" --region "$REGION" \
  --content-type "application/javascript" --cache-control "no-cache"
aws s3 cp "$STAGE/jsqr.min.js" "s3://$BUCKET/jsqr.min.js" --region "$REGION" \
  --content-type "application/javascript" --cache-control "public,max-age=300"
if [ "$DIST" != "none" ]; then aws cloudfront create-invalidation --distribution-id "$DIST" --paths "/*" >/dev/null; fi
rm -rf "$STAGE"

echo "▶ 5/5 Smoke test"
curl -fsS "$API_URL/health" && echo
curl -fsS -X POST "$API_URL/analyze" -H 'content-type: application/json' \
  -d '{"text":"Your electricity will be disconnected tonight 9.30pm call 9876543210 immediately"}' | head -c 200 && echo

echo ""
echo "✅ Deployed!"
echo "   App (live link): $SITE_URL   (CloudFront can take ~5 min to go live the first time)"
echo "   API:             $API_URL"
