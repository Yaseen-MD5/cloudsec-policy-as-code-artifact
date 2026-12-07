# Policy-as-Code for Cloud Misconfigurations and IAM Privileges: Evidence Package

Compact evidence package for the paper **"Automated Detection and Remediation of Cloud Misconfigurations and Excessive IAM Privileges Using Policy-as-Code"** (Yaseen Alduwayl, Abdullah Alessa; supervisor: Dr. Abdullah Albuali).

It contains the scripts, the OPA/Rego policy, the six authored Terraform fixtures, the retained result records and the offline verification utilities. It does **not** contain the manuscript.

## Verify in one minute (offline)

No AWS account, internet connection or scanner is needed. Python 3.9+ only.

```bash
python3 reproducibility/check_hashes.py      # 47/47 files match the recorded SHA-256 hashes
python3 reproducibility/verify_evidence.py   # recounts the retained evidence; prints "status": "PASS"
```

`verify_evidence.py` recounts what is retained here: 401 manifest rows → 394 unique attempts → 360 successes and 34 exclusions (23 clone, 8 no Terraform, 3 scanner failures); the six fixtures and nine recorded edits; and the IAM action lists (20 → 6). It does not rerun scanners, contact AWS or prove that a policy is minimal.

## Where to start: one finding-to-outcome trace

[`WORKED_EXAMPLE.md`](WORKED_EXAMPLE.md) follows one fixture from the OPA finding, through the source edit, to the before/after record, and follows the IAM role from the original policy to the saved call outcomes.

## What each folder supports

The paper reports three different kinds of evidence. They are kept apart here on purpose and are never merged into one accuracy number.

| Evidence type | Files | What it supports | What it does not support |
|---|---|---|---|
| **Scanner counts** on a public corpus | `data/realworld/`, `data/terragoat/` | Completion of Checkov and Trivy runs, total failed checks, recorded runtimes | Detection accuracy or prevalence; the corpus has no independent labels |
| **Fixture closure** on six authored fixtures | `reproducibility/gold_suite/`, `data/gold/`, `reproducibility/implementation/policies/` | The nine targeted OPA conditions are present before and absent after the recorded edit | General repair; other Checkov and Trivy findings remain |
| **Bounded IAM workload** on one live role | `data/iam/`, `evidence/screenshots/` | The activity-derived candidate (6 of 20 listed actions) matches the Access Analyzer candidate, six tested calls succeed and one removed call is denied | Minimal least privilege, or behaviour beyond the six tested calls |

## Folder map

| Path | Contents |
|---|---|
| `data/realworld/manifest.csv` | One row per repository attempt (394): status, commit, clone seconds, error. `FINAL_CORPUS_RESULTS.txt` holds the summary totals. |
| `data/terragoat/` | Normalized Checkov and Trivy findings on the TerraGoat benchmark (static scan only). |
| `data/gold/` | `ground_truth.csv`, `remediation_log.csv` (nine edits), baseline and before/after summaries. |
| `data/iam/` | Original, proposed, applied and Access Analyzer policies; CloudTrail events; workload run; functional validation; comparison metrics. |
| `reproducibility/gold_suite/` | Six authored Terraform fixtures and their ground truth. |
| `reproducibility/implementation/` | Python scripts, `policies/terraform_security.rego`, and the Terraform for the read-only IAM test role. |
| `reproducibility/verify_evidence.py` | Offline recount of the retained evidence. |
| `reproducibility/check_hashes.py` | Integrity check against `protected_files_sha256.json`. |
| `evidence/screenshots/` | The three screenshots used in the paper, with crop provenance in `evidence/screenshot_provenance.csv`. |

## Known limits of this package

- Corpus finding totals and runtime aggregates, and the Gold before/after scan totals, are **summary-derived**. The full per-run scanner reports were not retained.
- Complete dependency locks, resource profiles (CPU, peak memory) and billing measurements were not recorded.
- Scripts and `manifest.csv` contain local paths (`/home/researcher/...`) from the original run. They are left unchanged so the recorded hashes remain valid.
- The AWS account ID is replaced by `ACCOUNT_REDACTED` in all retained records.

## Re-running the experiments (optional)

Requires Terraform, OPA, Checkov, Trivy, `pip install -r reproducibility/implementation/requirements.txt`, and, for the IAM part, an isolated AWS research account. The scripts were written to be run from `reproducibility/implementation/`; the fixtures live one level up, so pass them explicitly.

```bash
cd reproducibility/implementation

# Source scan and plan validation on the six fixtures (before)
python3 scripts/run_gold_suite.py --suite ../gold_suite --out ../../results/gold/before

# Apply the nine recorded edits to a copy, then repeat the scan (after)
python3 scripts/remediate_gold_suite.py --src ../gold_suite --dst ../../results/gold_suite_remediated
python3 scripts/run_gold_suite.py --suite ../../results/gold_suite_remediated --out ../../results/gold/after
```

The IAM lab (`aws_lab/`, `collect_iam_events.py`, `analyze_iam.py`, `compare_access_analyzer.py`, `apply_least_privilege.py`, `validate_least_privilege.py`) uses read, list and describe actions only. Use a fresh account, enable MFA and a budget alert, never commit credentials, and never deploy TerraGoat.

## Citation and license

Citation: *to be added after the repository is archived (DOI).*
License: *to be chosen by the authors before the repository is made public.*
