terraform {
  required_providers {
    aws        = { source = "hashicorp/aws", version = "~> 5.0" }
    github     = { source = "integrations/github", version = "~> 6.0" }
    cloudflare = { source = "cloudflare/cloudflare", version = "~> 4.0" }
  }
}

provider "aws" {
  region     = "eu-west-2"
  access_key = "@@aws-access-key:provider_key_id@@"
  secret_key = "@@aws-secret-key:provider_secret@@"
}

provider "github" {
  owner = "acme-shop"
  token = "@@github-classic:provider@@"
}

provider "cloudflare" {
  api_token = "@@opaque-token:cloudflare=Cloudflare API token@@"
}

resource "aws_db_instance" "payments" {
  identifier          = "payments"
  engine              = "postgres"
  instance_class      = "db.t4g.medium"
  username            = "payments"
  password            = "@@password:rds@@"
  skip_final_snapshot = true
}

resource "aws_kms_key" "payments" {
  description = "payments data"
}

data "aws_iam_policy_document" "read" {
  statement {
    actions   = ["kms:Decrypt"]
    resources = ["arn:aws:kms:eu-west-2:@@text:account=AWS account number|381492027356@@:key/@@uuid:kms_key=KMS key ID@@"]
  }
}

variable "datadog_api_key" {
  type    = string
  default = "@@hex32:datadog=Datadog API key@@"
}
