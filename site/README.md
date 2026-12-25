# ocluso landing page

A static, dependency-free marketing page: `index.html`, `styles.css`, a small `script.js`
(copy buttons, motion, the tabs and the walkthrough), `favicon.svg`, `og.png` / `og.svg` (social card),
`404.html` and `robots.txt`. No build step, no npm, no CDN; it works offline.

## Visit counts

Every page loads GoatCounter (cookieless, no personal data) and counts to
`https://ocluso.goatcounter.com`; the numbers are on that dashboard. GoatCounter skips
`localhost`, so local previews aren't counted. To use another GoatCounter site code, change
`ocluso.goatcounter.com` in every `*.html`. To stop counting, delete the
`data-goatcounter` script tag from each page and put back the footer line "This site has
no trackers."

```
site/
├── index.html      # the page (placeholders documented in its top comment)
├── download.html   # the download page: one button, then what happens after you open the app
├── docs.html, docs-*.html  # developer docs, a page per part, written by docs.py from docs-src/ (see "The docs" below)
├── docs-src/       # their source: one file per part, and _page.html, the page they share (not uploaded)
├── integrations.html, guide-*.html  # the docs' Integrations part: written by guides.py from docs/integrations/*.md
├── diagram-*.svg   # their flow diagrams, drawn by diagrams.py
├── guides.py, diagrams.py  # run both after editing docs/integrations (not uploaded)
├── docs.py         # run after editing docs-src; it runs guides.py too (not uploaded)
├── styles.css
├── docs.css        # layout for the docs pages, the guides and the articles
├── script.js       # optional: copy buttons, motion, the tabs and the walkthrough (page works without it)
├── docs.js         # optional: docs sidebar highlighting (page works without it)
├── favicon.svg
├── favicon-32.png, apple-touch-icon.png, icon-192.png  # the same mark as PNG, for link previews, iOS and search results
├── og.png          # 1200×630 social image (og.svg is its source)
├── app-*.webp      # pictures of the Mac app, with the windows' own round corners (made-up keys): gui/render-pages.sh --site draws them
├── 404.html
├── robots.txt
├── deploy.sh       # S3 sync + optional CloudFront invalidation (not uploaded)
├── infra/main.tf   # optional OpenTofu/Terraform: private S3 + CloudFront OAC (not uploaded)
└── README.md       # this file (not uploaded)
```

## The look

Ink and mint, as the Mac app: the colours are the variables at the top of `styles.css`, shared by
every page. The home page's first picture, the rules board and the conversation are drawn in HTML
(made-up keys), not screenshots.

Motion is extra: all of it sits behind `prefers-reduced-motion: no-preference` at the end of
`styles.css`, and without `script.js` or with Reduce Motion on each drawing shows its last frame.
A browser tab in the background doesn't play it. To see real frames without a window:

```sh
chrome --headless=new --window-size=1280,13250 --virtual-time-budget=2500 \
  --screenshot=page.png http://localhost:8080/index.html      # add --force-prefers-reduced-motion for the still page
```

## The docs

The docs are eleven parts, and `docs.html` is the start page: what Ocluso does, and a map of the parts. Ten parts
are a page each (`docs-start.html`, `docs-bring.html`, …). The eleventh is Integrations: `integrations.html` and a
page for each guide. Every page has the same sidebar, which lists the parts and opens the one you are in; in
Integrations it opens further, to the group of guides you are in and the guide's own headings. They mirror the
repo's `README.md` and `docs/`; update both together.

Edit `docs-src/NAME.html`, then run `python3 site/docs.py`. A part is a run of `<section id="…">` blocks, each
with an `<h2>`; the parts, their order and their one-line descriptions are the `PARTS` list in `docs.py`. Write a
link to another topic as `href="#its-id"` wherever that topic lives: the script finds its page, and stops if an id
is missing or used twice. It also points every `docs.html#id` link in the other pages, `llms.txt` and `guides.py`
at the right page, and lists the parts in `sitemap.xml`.

The guides are Markdown in `docs/integrations/` (they also read well on GitHub); `guides.py` writes their pages
into the same frame, and `docs.py` runs it. `integrations.html` opens with `docs-src/tools.html`, each common tool
on a line, then goes on with `docs/integrations/README.md`. A new guide needs its file there, a line in that
README under its group, its name in `ORDER` in `guides.py`, and, for the "In the docs" list at its end, the ids
of the docs topics it leans on in `IN_DOCS`.
A guide's diagram is a list of steps in `diagrams.py`; add a line for the page to
`sitemap.xml` and `llms.txt`. In a guide, `(0.16)` after a name or at the end of a heading becomes the mark for
what is not released yet, and reads as plain text on GitHub.

The last section of that README, "Every service ocluso knows", is filled in by `guides.py` where the line
`<!-- services -->` stands: the rows are the repo README's table "Providers and checks", the names come from
`internal/checks/providers.go`, and which services give keys that end by themselves from `shortLabel` in
`internal/cli/shortauto.go`. Only `GUIDE_OF`, which guide covers a service, is kept by hand.

The docs were one page until 24 December 2026. `docs.html` forwards an old `docs.html#id` address to the page
that has the topic now, so links from outside still land.

## What is not released yet

Nothing is marked now: 0.16 is out. A part that is on main and in no release gets the next version as its
mark, `<span class="ver">0.17</span>` in `index.html` and `docs-src/*.html`, and `(0.17)` after a name in
`docs/integrations/*.md`. Say what the mark means in a `.ver-note` line on the home page and under "What's new"
in `docs-src/reference.html`. When that version is out, take the marks and those lines out again.

## Before publishing

Repository links already point to `https://github.com/ocluso/ocluso`. Replace the
remaining placeholder in `index.html`, `docs-src/_page.html`, `404.html` and `robots.txt`:

| Placeholder | Replace with |
|---|---|
| `https://ocluso.example.com` | the public site URL (canonical, `og:url`, `og:image`) |

```sh
grep -rl 'ocluso.example.com' site | xargs sed -i '' 's#ocluso.example.com#ocluso.dev#g'
```

To regenerate `og.png` after editing `og.svg` on macOS (no extra tools):

```sh
cd "$(mktemp -d)"
sed 's/width="1200" height="630" viewBox="0 0 1200 630"/width="750" height="750" viewBox="0 -285 1200 1200"/' ~/Projects/ocluso/site/og.svg > og.svg
qlmanage -t -s 1200 -o . og.svg && sips -c 630 1200 og.svg.png --out ~/Projects/ocluso/site/og.png
```

sips writes an alpha channel the card doesn't need; without it the file is about 40% smaller.

## Preview locally

Open `site/index.html` directly, or serve it (root-relative links in `404.html` need a server):

```sh
python3 -m http.server -d site 8080   # http://localhost:8080
```

## Deploy

`deploy.sh` stages a clean copy (without `deploy.sh`, `README.md` and `infra/`), rewrites
`?v=dev` asset URLs to a content hash, and runs `aws s3 sync --delete` with:

| Files | Cache-Control | Content-Type |
|---|---|---|
| `*.css *.js *.svg *.png *.webp` | `public, max-age=31536000, immutable` | inferred from extension |
| `*.html` | `public, max-age=0, must-revalidate` | `text/html; charset=utf-8` |
| `*.txt` | `public, max-age=3600` | `text/plain; charset=utf-8` |

```sh
DRYRUN=1 BUCKET=my-site-bucket site/deploy.sh                       # preview
BUCKET=my-site-bucket AWS_PROFILE=web site/deploy.sh                # S3 website hosting
BUCKET=my-site-bucket DISTRIBUTION_ID=E1234567890ABC site/deploy.sh # + CloudFront invalidation
```

Required IAM permissions for the deploying identity: `s3:ListBucket` on the bucket,
`s3:PutObject` and `s3:DeleteObject` on `bucket/*`, and `cloudfront:CreateInvalidation` on the
distribution if you pass `DISTRIBUTION_ID`.

---

## Hosting option 1: S3 static website hosting (simplest)

Public bucket, served over **HTTP only** from `http://BUCKET.s3-website-REGION.amazonaws.com`
(or `s3-website.REGION` in some regions). Fine for a quick preview; use option 2 for HTTPS
and a custom domain.

```sh
BUCKET=ocluso-site-example
REGION=us-east-1

# 1. Create the bucket (outside us-east-1 add:
#    --create-bucket-configuration LocationConstraint=$REGION)
aws s3api create-bucket --bucket "$BUCKET" --region "$REGION"

# 2. Allow a public bucket policy on this bucket (account-level Block Public Access
#    must also allow it).
aws s3api put-public-access-block --bucket "$BUCKET" \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=false,RestrictPublicBuckets=false

# 3. Public-read policy (see JSON below)
aws s3api put-bucket-policy --bucket "$BUCKET" --policy file://public-read.json

# 4. Website configuration: index and error documents
aws s3 website "s3://$BUCKET" --index-document index.html --error-document 404.html

# 5. Upload
BUCKET=$BUCKET site/deploy.sh
```

`public-read.json` (replace the bucket name):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "PublicReadGetObject",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::ocluso-site-example/*"
    }
  ]
}
```

## Hosting option 2 (recommended): private S3 + CloudFront with Origin Access Control

The bucket stays fully private (Block Public Access on); only your CloudFront distribution can
read it, via OAC. You get HTTPS, HTTP/2+3, compression, edge caching and an optional custom
domain with an ACM certificate.

The quickest path is the OpenTofu/Terraform config in [`infra/main.tf`](infra/main.tf):

```sh
cd site/infra
tofu init
tofu apply -var bucket_name=ocluso-site-example
# optional custom domain (certificate must be in us-east-1 and already validated):
#   -var domain_name=ocluso.example.com -var acm_certificate_arn=arn:aws:acm:us-east-1:…
BUCKET=$(tofu output -raw bucket) DISTRIBUTION_ID=$(tofu output -raw distribution_id) ../deploy.sh
```

Then point DNS at `tofu output -raw distribution_domain_name` (Route 53 alias record, or a
CNAME at another DNS provider).

### Same thing with the AWS CLI

```sh
BUCKET=ocluso-site-example
REGION=us-east-1
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)

# 1. Private bucket (Block Public Access stays on, which is the default for new buckets)
aws s3api create-bucket --bucket "$BUCKET" --region "$REGION"
aws s3api put-public-access-block --bucket "$BUCKET" \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true

# 2. Origin Access Control
OAC_ID=$(aws cloudfront create-origin-access-control \
  --origin-access-control-config Name=$BUCKET-oac,SigningProtocol=sigv4,SigningBehavior=always,OriginAccessControlOriginType=s3 \
  --query OriginAccessControl.Id --output text)

# 3. Distribution (fill BUCKET, REGION and OAC_ID into distribution.json below first)
DIST_ID=$(aws cloudfront create-distribution --distribution-config file://distribution.json \
  --query Distribution.Id --output text)

# 4. Let only that distribution read the bucket (oac-policy.json below)
aws s3api put-bucket-policy --bucket "$BUCKET" --policy file://oac-policy.json

# 5. Upload + invalidate
BUCKET=$BUCKET DISTRIBUTION_ID=$DIST_ID site/deploy.sh
aws cloudfront get-distribution --id "$DIST_ID" --query Distribution.DomainName --output text
```

`distribution.json`. Uses the AWS-managed `CachingOptimized` cache policy and
`SecurityHeadersPolicy` response headers policy (HSTS, nosniff, frame options, referrer policy).
The bucket has no `s3:ListBucket` grant, so missing keys return 403; both 403 and 404 are
mapped to `/404.html` with status 404.

```json
{
  "CallerReference": "ocluso-site-1",
  "Comment": "ocluso landing page",
  "Enabled": true,
  "DefaultRootObject": "index.html",
  "HttpVersion": "http2and3",
  "IsIPV6Enabled": true,
  "PriceClass": "PriceClass_100",
  "Origins": {
    "Quantity": 1,
    "Items": [
      {
        "Id": "s3-site",
        "DomainName": "BUCKET.s3.REGION.amazonaws.com",
        "OriginAccessControlId": "OAC_ID",
        "S3OriginConfig": { "OriginAccessIdentity": "" }
      }
    ]
  },
  "DefaultCacheBehavior": {
    "TargetOriginId": "s3-site",
    "ViewerProtocolPolicy": "redirect-to-https",
    "Compress": true,
    "CachePolicyId": "658327ea-f89d-4fab-a63d-7e88639e58f6",
    "ResponseHeadersPolicyId": "67f7725c-6f97-4210-82d7-5512b31e9d03",
    "AllowedMethods": {
      "Quantity": 2,
      "Items": ["GET", "HEAD"],
      "CachedMethods": { "Quantity": 2, "Items": ["GET", "HEAD"] }
    }
  },
  "CustomErrorResponses": {
    "Quantity": 2,
    "Items": [
      { "ErrorCode": 403, "ResponsePagePath": "/404.html", "ResponseCode": "404", "ErrorCachingMinTTL": 60 },
      { "ErrorCode": 404, "ResponsePagePath": "/404.html", "ResponseCode": "404", "ErrorCachingMinTTL": 60 }
    ]
  }
}
```

`oac-policy.json` (replace bucket name, account ID and distribution ID):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowCloudFrontServicePrincipalReadOnly",
      "Effect": "Allow",
      "Principal": { "Service": "cloudfront.amazonaws.com" },
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::ocluso-site-example/*",
      "Condition": {
        "StringEquals": {
          "AWS:SourceArn": "arn:aws:cloudfront::ACCOUNT_ID:distribution/DIST_ID"
        }
      }
    }
  ]
}
```

### Custom domain (ACM)

CloudFront only uses certificates from **us-east-1**:

```sh
aws acm request-certificate --region us-east-1 \
  --domain-name ocluso.example.com --validation-method DNS
# add the CNAME it asks for (aws acm describe-certificate … --query Certificate.DomainValidationOptions),
# wait for status ISSUED, then add to distribution.json and update the distribution:
#   "Aliases": { "Quantity": 1, "Items": ["ocluso.example.com"] },
#   "ViewerCertificate": { "ACMCertificateArn": "arn:aws:acm:us-east-1:…", "SSLSupportMethod": "sni-only",
#                          "MinimumProtocolVersion": "TLSv1.2_2021" }
# (update-distribution needs the full config plus --if-match with the current ETag)
```

Finally create a DNS record for the domain pointing at the distribution's `dxxxx.cloudfront.net`
name (Route 53 alias A/AAAA, or a CNAME elsewhere).
