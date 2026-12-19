#!/bin/bash
# OURCOMPUTE cloud deploy — run on the deploy box (internet + AWS CLI).
# Usage: ./deploy.sh [stack-name]   (default stack: freeai)
# Account-specific values and secrets live in secrets.env (gitignored).
set -euo pipefail
cd "$(dirname "$0")"
[ -f secrets.env ] && . ./secrets.env
STACK="${1:-freeai}"
REGION=us-east-2
CERT_ARN="${CERT_ARN:-}"
BUCKET="${BUCKET:?set BUCKET in secrets.env}"

echo "== bucket"
aws s3api head-bucket --bucket "$BUCKET" 2>/dev/null || aws s3 mb "s3://$BUCKET" --region "$REGION"

echo "== lambda zips"
rm -f /tmp/ourcompute-app.zip /tmp/ourcompute-stream.zip
(cd lambda && cp oauth_config.json /tmp/ 2>/dev/null || echo '{}' > /tmp/oauth_config.json
 zip -q /tmp/ourcompute-app.zip app.py /tmp/oauth_config.json
 zip -q /tmp/ourcompute-stream.zip stream.mjs)
aws s3 cp /tmp/ourcompute-app.zip "s3://$BUCKET/deploy/app.zip"
aws s3 cp /tmp/ourcompute-stream.zip "s3://$BUCKET/deploy/stream.zip"

echo "== stack"
aws cloudformation deploy --region "$REGION" --template-file template.yaml \
  --stack-name "$STACK" --capabilities CAPABILITY_IAM \
  --parameter-overrides SiteBucket="$BUCKET" OauthRedirectBase="" CertArn="$CERT_ARN"

DOMAIN=$(aws cloudformation describe-stacks --region "$REGION" --stack-name "$STACK" \
  --query "Stacks[0].Outputs[?OutputKey=='DistributionDomain'].OutputValue" --output text)
echo "CloudFront: https://$DOMAIN"

echo "== lambda code (CFN no-ops when only the zip changes — force it)"
aws lambda update-function-code --region "$REGION" --function-name freeai-api --s3-bucket "$BUCKET" --s3-key deploy/app.zip >/dev/null
aws lambda update-function-code --region "$REGION" --function-name freeai-stream --s3-bucket "$BUCKET" --s3-key deploy/stream.zip >/dev/null

echo "== oauth env (callback rides the API domain; landing rides the site)"
# the libp2p router (EC2 t3.micro, ourcompute-router) — nodes dial it, both Lambdas
# reach it over its public IP with the shared secret
ROUTER_URL="${ROUTER_URL:?set ROUTER_URL in secrets.env}"
ROUTER_SECRET="${ROUTER_SECRET:?set ROUTER_SECRET in secrets.env}"
aws lambda update-function-configuration --region "$REGION" --function-name freeai-api \
  --environment "Variables={TABLE_PREFIX=freeai-,OAUTH_REDIRECT_BASE=https://ldu2ghu761.execute-api.us-east-2.amazonaws.com,OAUTH_SITE_BASE=https://ourcompute.org,OURCOMPUTE_ROUTER=$ROUTER_URL,ROUTER_SECRET=$ROUTER_SECRET}" >/dev/null
aws lambda update-function-configuration --region "$REGION" --function-name freeai-stream \
  --environment "Variables={TARGET_FUNCTION=freeai-api,OURCOMPUTE_ROUTER=$ROUTER_URL,ROUTER_SECRET=$ROUTER_SECRET}" >/dev/null

echo "== site files"
aws s3 sync site/ "s3://$BUCKET/" --delete --exclude "deploy/*"

echo "done — CloudFront https://$DOMAIN"
