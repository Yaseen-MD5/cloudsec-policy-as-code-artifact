# Cloud Security Research Practical Pack

This pack supports the practical implementation for:

**Automated Detection and Remediation of Cloud Misconfigurations and Excessive IAM Privileges Using Policy-as-Code**

## Evidence model

Use four complementary sources:

1. **Published AWS Terraform corpus** — real-world repository list from the published Terraform security-adoption artifact.
2. **TerraGoat** — vulnerable-by-design Terraform benchmark (STATIC SCANNING ONLY; do not deploy it).
3. **Controlled Gold Test Suite** — six known Terraform misconfiguration scenarios for ground-truth detection/remediation testing.
4. **Controlled AWS CloudTrail/IAM activity** — benign live AWS API activity performed through an intentionally over-permissioned read-only test role.

## Important safety/cost rules

- Use a fresh, isolated AWS research account.
- Enable MFA and a small AWS Budget alert before experiments.
- Never deploy TerraGoat.
- The live IAM lab uses read/list/describe actions only.
- Do not put AWS access keys in source files or screenshots.
- Do not publish AWS account IDs, credentials, or CloudTrail bucket names unnecessarily.

## Folder map

- `scripts/` experiment automation
- `policies/` OPA/Rego policy
- `gold_suite/` controlled Terraform test cases
- `aws_lab/` safe live IAM-role lab
- `datasets/` downloaded datasets/benchmarks
- `results/` generated experiment outputs
- `evidence/` screenshot checklist

## Recommended experiment order

1. Install tools and verify versions.
2. Download the real-world dataset and TerraGoat.
3. Run TerraGoat baseline scans.
4. Run controlled Gold Test Suite scans and OPA policy.
5. Run automatic remediation on the Gold Test Suite and re-scan.
6. Run the published real-world corpus batch scan (start with a pilot, then increase).
7. Configure the isolated AWS account and CloudTrail trail.
8. Deploy only the safe `aws_lab` IAM role.
9. Run the controlled IAM workload.
10. Collect role activity from CloudTrail.
11. Generate our least-privilege policy and metrics.
12. Generate the AWS IAM Access Analyzer policy from the same time window.
13. Compare the proposed policy with Access Analyzer and the known ground truth.
14. Apply the proposed narrower inline policy and run functional + negative-control validation.
15. Export final tables/charts and retain raw JSON/CSV results.

See the chat runbook for exact commands and screenshot points.
