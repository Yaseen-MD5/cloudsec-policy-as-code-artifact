#!/usr/bin/env python3
import argparse, boto3, json
from pathlib import Path

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--role-name", default="cloudsec-experiment-role")
    ap.add_argument("--policy-name", default="cloudsec-explicit-readonly-policy")
    ap.add_argument("--policy", required=True)
    args = ap.parse_args()

    policy = json.loads(Path(args.policy).read_text(encoding="utf-8"))
    iam = boto3.client("iam")
    iam.put_role_policy(
        RoleName=args.role_name,
        PolicyName=args.policy_name,
        PolicyDocument=json.dumps(policy)
    )
    print(f"Updated inline policy {args.policy_name} on role {args.role_name}.")
    print("The role is now restricted to the proposed observed-action policy.")

if __name__ == "__main__":
    main()
