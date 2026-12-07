terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "mock"
  secret_key                  = "mock"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
  skip_region_validation      = true
}

resource "aws_cloudtrail" "research" {
  name                          = "cloudsec-gold-trail"
  s3_bucket_name                = "cloudsec-static-placeholder"
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = false
}
