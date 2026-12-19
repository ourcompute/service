#!/bin/bash
# OURCOMPUTE cloud deploy — run on this box (internet + AWS CLI).
# Usage: ./deploy.sh [stack-name]   (default stack: freeai)
set -euo pipefail
cd "$(dirname "$0")"
STACK="${1:-freeai}"
REGION=us-east-2
CERT_ARN="${CERT_ARN-arn:aws:acm:us-east-1:441336784114:certificate/60204cd4-f00f-4fb8-95cf-7d1e0e3de381}"
BUCKET="freeai-site-441336784114"

echo "== bucket"
aws s3api head-bucket --bucket "$BUCKET" 2>/dev/null || aws s3 mb "s3://$BUCKET" --region "$REGION"

echo "== lambda zips"
rm -f /tmp/ourcompute-app.zip /tmp/ourcompute-stream.zip
rm -rf /tmp/ourcompute-deps && mkdir -p /tmp/ourcompute-deps
pip3 install -q --target /tmp/ourcompute-deps --only-binary :all: \
  --platform manylinux2014_x86_64 --python-version 3.13 --implementation cp cryptography >/dev/null
(cd lambda && cp oauth_config.json /tmp/ 2>/dev/null || echo '{}' > /tmp/oauth_config.json
 zip -q /tmp/ourcompute-app.zip app.py /tmp/oauth_config.json
 (cd /tmp/ourcompute-deps && zip -q -r /tmp/ourcompute-app.zip .)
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
ROUTER_URL="http://18.222.235.166:8090"
ROUTER_SECRET="aef8bf0d224ebb1af70a05441da66f999ef5de11da686823fbc68bd95cec31e8"
aws lambda update-function-configuration --region "$REGION" --function-name freeai-api \
  --environment "Variables={TABLE_PREFIX=freeai-,OAUTH_REDIRECT_BASE=https://ldu2ghu761.execute-api.us-east-2.amazonaws.com,OAUTH_SITE_BASE=https://ourcompute.org,OURCOMPUTE_ROUTER=$ROUTER_URL,ROUTER_SECRET=$ROUTER_SECRET}" >/dev/null
aws lambda update-function-configuration --region "$REGION" --function-name freeai-stream \
  --environment "Variables={TARGET_FUNCTION=freeai-api,OURCOMPUTE_ROUTER=$ROUTER_URL,ROUTER_SECRET=$ROUTER_SECRET}" >/dev/null

echo "== site files"
aws s3 sync site/ "s3://$BUCKET/" --delete --exclude "deploy/*"

echo "done — CloudFront https://$DOMAIN"
