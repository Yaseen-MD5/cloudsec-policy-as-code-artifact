# Worked example: from finding to outcome

Two traces, one per path. Every value below is quoted from a retained file, which is named next to it.

## A. Configuration path: fixture `03_iam_wildcard`

**1. Finding.** The authored fixture `reproducibility/gold_suite/03_iam_wildcard/main.tf` defines an IAM policy that allows every action on every resource:

```hcl
Statement = [{
  Effect   = "Allow"
  Action   = "*"
  Resource = "*"
}]
```

The OPA rule `OPA_IAM_WILDCARD` in `reproducibility/implementation/policies/terraform_security.rego` fires on the Terraform plan JSON when a statement has `Action == "*"`. Message: "IAM policy contains wildcard Action".

**2. Edit.** `scripts/remediate_gold_suite.py` applies one fixed text replacement to this fixture (`data/gold/remediation_log.csv`, row `03_iam_wildcard, Replace wildcard action, yes`):

```diff
-    Action   = "*"
+    Action   = ["ec2:DescribeInstances", "ec2:DescribeRegions"]
```

**3. Before and after** (`data/gold/gold_before_after_summary.txt`):

| Check | Before | After |
|---|---|---|
| OPA targeted condition | 1 | 0 |
| Checkov failed checks | 9 | 0 |
| Trivy failed checks | 0 | 0 |

The same record for all six fixtures, with the totals:

| Fixture | OPA before → after | Checkov before → after | Trivy before → after |
|---|---|---|---|
| 01 EBS encryption | 1 → 0 | 2 → 1 | 2 → 1 |
| 02 Public SSH | 1 → 0 | 4 → 3 | 3 → 2 |
| 03 IAM wildcard | 1 → 0 | 9 → 0 | 0 → 0 |
| 04 S3 public access | 4 → 0 | 11 → 6 | 7 → 3 |
| 05 CloudTrail validation | 1 → 0 | 4 → 3 | 3 → 2 |
| 06 S3 versioning | 1 → 0 | 7 → 6 | 8 → 7 |
| **Total** | **9 → 0** | **37 → 19** | **23 → 15** |

**How to read it.** All nine targeted policy conditions were resolved across the six fixtures. Other Checkov and Trivy findings remained (19 and 15). The Checkov and Trivy figures come from the summary file, not from retained per-run reports.

## B. IAM path: role `cloudsec-experiment-role`

**1. Original policy.** `data/iam/original_role_policy.json` lists 20 allowed actions on `Resource: "*"`.

**2. Observed activity.** `data/iam/cloudtrail_events.json` holds six events from the controlled workload, each with its `mappedIamAction`: `ec2:DescribeRegions`, `ec2:DescribeInstances`, `iam:ListRoles`, `iam:GetAccountSummary`, `cloudwatch:DescribeAlarms`, `sts:GetCallerIdentity`.

**3. Candidate policy.** `data/iam/proposed_least_privilege_policy.json` keeps exactly those six actions. 14 of the 20 listed actions are removed, a 70.0% reduction in listed actions (`data/iam/FINAL_IAM_RESULTS.txt`). This counts action entries, not risk; resources remain `*`.

**4. Comparison.** `data/iam/access_analyzer_comparison.json`: the IAM Access Analyzer policy generated from the same activity lists the same six actions (TP 6, FP 0, FN 0). Both methods use the same activity source, so agreement is a consistency check, not independent proof.

**5. Saved call outcomes** (`data/iam/functional_validation.json`, after the candidate was applied; fresh session):

| Call | Expected | Observed | Result |
|---|---|---|---|
| `ec2:DescribeRegions` | allow | allow | pass |
| `ec2:DescribeInstances` | allow | allow | pass |
| `iam:ListRoles` | allow | allow | pass |
| `iam:GetAccountSummary` | allow | allow | pass |
| `cloudwatch:DescribeAlarms` | allow | allow | pass |
| `sts:GetCallerIdentity` | allow | allow | pass |
| `ec2:DescribeVpcs` (removed) | deny | deny (`UnauthorizedOperation`) | pass |

**How to read it.** Five of the six successful calls depend on a granted permission. `sts:GetCallerIdentity` needs no explicit grant, so it does not test the policy. Only one removed action (`ec2:DescribeVpcs`) was exercised; the other thirteen were not individually tested. The result covers this role and this six-call workload only.

Screenshots of the same evidence are in `evidence/screenshots/` (account identifiers cropped out; see `evidence/screenshot_provenance.csv`).
