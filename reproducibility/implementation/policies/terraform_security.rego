package cloudsec.terraform

import rego.v1

deny contains {"id": "OPA_EBS_ENCRYPTION", "resource": rc.address, "message": "EBS volume encryption is disabled"} if {
  some rc in input.resource_changes
  rc.type == "aws_ebs_volume"
  rc.change.after.encrypted == false
}

deny contains {"id": "OPA_PUBLIC_SSH", "resource": rc.address, "message": "SSH is open to 0.0.0.0/0"} if {
  some rc in input.resource_changes
  rc.type == "aws_security_group"
  some rule in rc.change.after.ingress
  rule.from_port <= 22
  rule.to_port >= 22
  "0.0.0.0/0" in rule.cidr_blocks
}

deny contains {"id": "OPA_S3_PUBLIC_ACCESS", "resource": rc.address, "message": "S3 public access block is incomplete"} if {
  some rc in input.resource_changes
  rc.type == "aws_s3_bucket_public_access_block"
  after := rc.change.after
  not after.block_public_acls
}

deny contains {"id": "OPA_S3_PUBLIC_POLICY", "resource": rc.address, "message": "S3 public policy blocking is disabled"} if {
  some rc in input.resource_changes
  rc.type == "aws_s3_bucket_public_access_block"
  after := rc.change.after
  not after.block_public_policy
}

deny contains {"id": "OPA_S3_IGNORE_PUBLIC_ACLS", "resource": rc.address, "message": "S3 public ACL ignoring is disabled"} if {
  some rc in input.resource_changes
  rc.type == "aws_s3_bucket_public_access_block"
  after := rc.change.after
  not after.ignore_public_acls
}

deny contains {"id": "OPA_S3_RESTRICT_PUBLIC", "resource": rc.address, "message": "S3 public bucket restriction is disabled"} if {
  some rc in input.resource_changes
  rc.type == "aws_s3_bucket_public_access_block"
  after := rc.change.after
  not after.restrict_public_buckets
}

deny contains {"id": "OPA_CLOUDTRAIL_VALIDATION", "resource": rc.address, "message": "CloudTrail log file validation is disabled"} if {
  some rc in input.resource_changes
  rc.type == "aws_cloudtrail"
  rc.change.after.enable_log_file_validation == false
}

deny contains {"id": "OPA_S3_VERSIONING", "resource": rc.address, "message": "S3 versioning is not enabled"} if {
  some rc in input.resource_changes
  rc.type == "aws_s3_bucket_versioning"
  some cfg in rc.change.after.versioning_configuration
  cfg.status != "Enabled"
}

deny contains {"id": "OPA_IAM_WILDCARD", "resource": rc.address, "message": "IAM policy contains wildcard Action"} if {
  some rc in input.resource_changes
  rc.type == "aws_iam_policy"
  policy := json.unmarshal(rc.change.after.policy)
  some stmt in policy.Statement
  stmt.Action == "*"
}
