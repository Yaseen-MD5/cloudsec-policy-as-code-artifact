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
  region = var.aws_region
}

data "aws_caller_identity" "current" {}

resource "aws_iam_role" "experiment" {
  name = "cloudsec-experiment-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
      }
      Action = "sts:AssumeRole"
    }]
  })

  tags = {
    Project = "cloudsec-research"
    Purpose = "controlled-least-privilege-experiment"
  }
}

resource "aws_iam_role_policy" "intentionally_excessive_readonly" {
  name = "cloudsec-explicit-readonly-policy"
  role = aws_iam_role.experiment.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "ec2:DescribeInstances",
        "ec2:DescribeRegions",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeVpcs",
        "ec2:DescribeSubnets",
        "ec2:DescribeVolumes",
        "ec2:DescribeImages",
        "ec2:DescribeAvailabilityZones",

        "iam:ListRoles",
        "iam:ListUsers",
        "iam:ListPolicies",
        "iam:GetAccountSummary",
        "iam:GetRole",
        "iam:GetUser",

        "cloudwatch:ListMetrics",
        "cloudwatch:DescribeAlarms",
        "cloudwatch:GetMetricData",
        "cloudwatch:GetMetricStatistics",
        "cloudwatch:ListDashboards",

        "sts:GetCallerIdentity"
      ]
      Resource = "*"
    }]
  })
}

output "experiment_role_arn" {
  value = aws_iam_role.experiment.arn
}

output "account_id" {
  value     = data.aws_caller_identity.current.account_id
  sensitive = true
}
