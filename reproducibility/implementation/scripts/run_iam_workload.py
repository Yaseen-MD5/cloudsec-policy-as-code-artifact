#!/usr/bin/env python3
import argparse, boto3, json
from datetime import datetime, timezone
from pathlib import Path

ACTIONS = [
    "ec2:DescribeRegions",
    "ec2:DescribeInstances",
    "iam:ListRoles",
    "iam:GetAccountSummary",
    "cloudwatch:DescribeAlarms",
    "sts:GetCallerIdentity",
]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--role-arn", required=True)
    ap.add_argument("--region", default="us-east-1")
    ap.add_argument("--out", default="results/iam/workload_run.json")
    args = ap.parse_args()

    sts0 = boto3.client("sts", region_name=args.region)
    start = datetime.now(timezone.utc)
    assumed = sts0.assume_role(
        RoleArn=args.role_arn,
        RoleSessionName="cloudsec-research-session",
        DurationSeconds=3600
    )
    c = assumed["Credentials"]
    kw = dict(
        aws_access_key_id=c["AccessKeyId"],
        aws_secret_access_key=c["SecretAccessKey"],
        aws_session_token=c["SessionToken"],
        region_name=args.region,
    )

    results = []

    ec2 = boto3.client("ec2", **kw)
    ec2.describe_regions()
    results.append("ec2:DescribeRegions")
    ec2.describe_instances(MaxResults=5)
    results.append("ec2:DescribeInstances")

    iam = boto3.client("iam", **kw)
    iam.list_roles(MaxItems=5)
    results.append("iam:ListRoles")
    iam.get_account_summary()
    results.append("iam:GetAccountSummary")

    cw = boto3.client("cloudwatch", **kw)
    cw.describe_alarms()
    results.append("cloudwatch:DescribeAlarms")

    sts = boto3.client("sts", **kw)
    sts.get_caller_identity()
    results.append("sts:GetCallerIdentity")

    end = datetime.now(timezone.utc)
    out = {
        "role_arn": args.role_arn,
        "session_name": "cloudsec-research-session",
        "region": args.region,
        "start_time": start.isoformat(),
        "end_time": end.isoformat(),
        "ground_truth_required_actions": ACTIONS,
        "successfully_executed_actions": results,
    }
    p = Path(args.out)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))

if __name__ == "__main__":
    main()
