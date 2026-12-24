#!/bin/sh
# Deploy the ocluso landing page to an S3 bucket, optionally invalidating CloudFront.
#
# Usage (from anywhere):
#   BUCKET=my-site-bucket site/deploy.sh
#   BUCKET=my-site-bucket DISTRIBUTION_ID=E1234567890ABC AWS_PROFILE=prod AWS_REGION=us-east-1 site/deploy.sh
#   DRYRUN=1 BUCKET=my-site-bucket site/deploy.sh      # show what would change, upload nothing
#
# Env:
#   BUCKET           (required) target bucket name, without s3://
#   DISTRIBUTION_ID  (optional) CloudFront distribution to invalidate after upload
#   PREFIX           (optional) key prefix inside the bucket, e.g. "www" (default: bucket root)
#   AWS_PROFILE, AWS_REGION / AWS_DEFAULT_REGION  are read by the aws CLI directly.
#   DRYRUN=1         pass --dryrun to every sync and skip the invalidation.
#
# Caching: HTML/txt are served with "no-cache" so updates show up immediately; css/js/svg/png
# get a one-year immutable cache. That is safe because every HTML reference to them carries
# "?v=dev", which this script rewrites to a content hash of the assets in the uploaded copy.
set -eu

: "${BUCKET:?set BUCKET to the target S3 bucket name (no s3:// prefix)}"
DISTRIBUTION_ID=${DISTRIBUTION_ID:-}
PREFIX=${PREFIX:-}
DRYRUN=${DRYRUN:-}

command -v aws >/dev/null 2>&1 || { echo "deploy.sh: aws CLI not found in PATH" >&2; exit 1; }

SITE_DIR=$(cd "$(dirname "$0")" && pwd)
DEST="s3://$BUCKET"
[ -n "$PREFIX" ] && DEST="$DEST/${PREFIX%/}"

# Stage a clean copy: no deploy tooling, docs or infra code in the bucket.
TMPBASE=${TMPDIR:-/tmp}
STAGE=$(mktemp -d "${TMPBASE%/}/ocluso-site.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT
trap 'exit 130' INT TERM
(cd "$SITE_DIR" && find . \( -path ./infra -o -path ./docs-src \) -prune -o -type f \
  ! -name deploy.sh ! -name README.md ! -name '*.py' ! -name '.DS_Store' ! -name '.*.swp' -print) |
while IFS= read -r f; do
  mkdir -p "$STAGE/$(dirname "$f")"
  cp "$SITE_DIR/$f" "$STAGE/$f"
done

# Cache-busting version: checksum of the long-cached assets (POSIX cksum; no shasum needed).
VERSION=$(cat "$STAGE"/*.css "$STAGE"/*.js "$STAGE"/*.svg 2>/dev/null | cksum | cut -d' ' -f1)
for f in "$STAGE"/*.html; do
  sed "s/?v=dev/?v=$VERSION/g" "$f" > "$f.tmp" && mv "$f.tmp" "$f"
done

set --
[ -n "$DRYRUN" ] && set -- --dryrun

echo "Deploying $SITE_DIR -> $DEST (asset version $VERSION)${DRYRUN:+ [dry run]}"

# 1) Long-lived static assets. Content types are inferred from the extension
#    (text/css, application/javascript, image/svg+xml, image/png).
aws s3 sync "$STAGE" "$DEST" --delete "$@" \
  --exclude '*' \
  --include '*.css' --include '*.js' --include '*.svg' --include '*.png' \
  --include '*.ico' --include '*.webp' --include '*.woff2' \
  --cache-control 'public, max-age=31536000, immutable'

# 2) HTML: always revalidate, explicit UTF-8 content type.
aws s3 sync "$STAGE" "$DEST" --delete "$@" \
  --exclude '*' --include '*.html' \
  --content-type 'text/html; charset=utf-8' \
  --cache-control 'public, max-age=0, must-revalidate'

# 3) Plain text (robots.txt).
aws s3 sync "$STAGE" "$DEST" --delete "$@" \
  --exclude '*' --include '*.txt' \
  --content-type 'text/plain; charset=utf-8' \
  --cache-control 'public, max-age=3600'

# 4) Anything else (none today): short cache, inferred type. Also prunes stale keys
#    under DEST that match none of the patterns above.
aws s3 sync "$STAGE" "$DEST" --delete "$@" \
  --exclude '*.css' --exclude '*.js' --exclude '*.svg' --exclude '*.png' \
  --exclude '*.ico' --exclude '*.webp' --exclude '*.woff2' \
  --exclude '*.html' --exclude '*.txt' \
  --cache-control 'public, max-age=300'

if [ -n "$DISTRIBUTION_ID" ]; then
  if [ -n "$DRYRUN" ]; then
    echo "[dry run] would invalidate CloudFront distribution $DISTRIBUTION_ID (/*)"
  else
    # "/*" counts as a single invalidation path.
    aws cloudfront create-invalidation --distribution-id "$DISTRIBUTION_ID" --paths '/*' \
      --query 'Invalidation.Id' --output text
  fi
fi

echo "Done."
