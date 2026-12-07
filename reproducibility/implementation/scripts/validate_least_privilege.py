#!/usr/bin/env python3
import argparse, boto3, json
from botocore.exceptions import ClientError
from pathlib import Path
from datetime import datetime, timezone

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--role-arn", required=True)
    ap.add_argument("--region", default="us-east-1")
    ap.add_argument("--out", default="results/iam/functional_validation.json")
    args = ap.parse_args()

    base = boto3.client("sts", region_name=args.region)
    assumed = base.assume_role(
        RoleArn=args.role_arn,
        RoleSessionName="cloudsec-validation-session",
        DurationSeconds=3600
    )
    c = assumed["Credentials"]
    kw = dict(
        aws_access_key_id=c["AccessKeyId"],
        aws_secret_access_key=c["SecretAccessKey"],
        aws_session_token=c["SessionToken"],
        region_name=args.region,
    )

    tests = []

    def check(name, fn, expected="allow"):
        try:
            fn()
            observed = "allow"
            err = None
        except ClientError as e:
            observed = "deny"
            err = e.response.get("Error",{}).get("Code")
        tests.append({"action":name,"expected":expected,"observed":observed,
                      "pass": observed == expected, "error":err})

    ec2 = boto3.client("ec2", **kw)
    iam = boto3.client("iam", **kw)
    cw = boto3.client("cloudwatch", **kw)
    sts = boto3.client("sts", **kw)

    # Legitimate workload: these should still work.
    check("ec2:DescribeRegions", lambda: ec2.describe_regions())
    check("ec2:DescribeInstances", lambda: ec2.describe_instances(MaxResults=5))
    check("iam:ListRoles", lambda: iam.list_roles(MaxItems=5))
    check("iam:GetAccountSummary", lambda: iam.get_account_summary())
    check("cloudwatch:DescribeAlarms", lambda: cw.describe_alarms())
    check("sts:GetCallerIdentity", lambda: sts.get_caller_identity())

    # Negative control: this was intentionally granted originally but never used.
    check("ec2:DescribeVpcs", lambda: ec2.describe_vpcs(MaxResults=5), expected="deny")

    result = {
        "time": datetime.now(timezone.utc).isoformat(),
        "role_arn": args.role_arn,
        "tests": tests,
        "all_expected_results_observed": all(t["pass"] for t in tests)
    }
    p = Path(args.out)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
