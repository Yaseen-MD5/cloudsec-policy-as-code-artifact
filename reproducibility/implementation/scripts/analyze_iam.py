#!/usr/bin/env python3
import argparse, json
from pathlib import Path

ORIGINAL_ACTIONS = [
    "ec2:DescribeInstances","ec2:DescribeRegions","ec2:DescribeSecurityGroups",
    "ec2:DescribeVpcs","ec2:DescribeSubnets","ec2:DescribeVolumes",
    "ec2:DescribeImages","ec2:DescribeAvailabilityZones",
    "iam:ListRoles","iam:ListUsers","iam:ListPolicies","iam:GetAccountSummary",
    "iam:GetRole","iam:GetUser",
    "cloudwatch:ListMetrics","cloudwatch:DescribeAlarms","cloudwatch:GetMetricData",
    "cloudwatch:GetMetricStatistics","cloudwatch:ListDashboards",
    "sts:GetCallerIdentity"
]

def metrics(recommended, truth):
    r, t = set(recommended), set(truth)
    tp = len(r & t)
    fp = len(r - t)
    fn = len(t - r)
    precision = tp/(tp+fp) if tp+fp else 0
    recall = tp/(tp+fn) if tp+fn else 0
    f1 = 2*precision*recall/(precision+recall) if precision+recall else 0
    return dict(tp=tp,fp=fp,fn=fn,precision=precision,recall=recall,f1=f1)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", required=True)
    ap.add_argument("--workload", required=True)
    ap.add_argument("--out-dir", default="results/iam")
    args = ap.parse_args()

    events = json.loads(Path(args.events).read_text(encoding="utf-8"))
    workload = json.loads(Path(args.workload).read_text(encoding="utf-8"))
    truth = workload["ground_truth_required_actions"]

    observed = sorted({
        e.get("mappedIamAction") for e in events
        if e.get("mappedIamAction") in ORIGINAL_ACTIONS
    })

    policy = {
        "Version":"2012-10-17",
        "Statement":[{
            "Effect":"Allow",
            "Action":observed,
            "Resource":"*"
        }]
    }
    m = metrics(observed, truth)
    m.update({
        "original_action_count": len(ORIGINAL_ACTIONS),
        "recommended_action_count": len(observed),
        "removed_action_count": len(set(ORIGINAL_ACTIONS)-set(observed)),
        "privilege_reduction_percent":
            round(100*(len(set(ORIGINAL_ACTIONS)-set(observed))/len(ORIGINAL_ACTIONS)),2),
        "original_actions": ORIGINAL_ACTIONS,
        "observed_recommended_actions": observed,
        "ground_truth_actions": truth,
    })

    out = Path(args.out_dir); out.mkdir(parents=True, exist_ok=True)
    (out/"proposed_least_privilege_policy.json").write_text(json.dumps(policy,indent=2),encoding="utf-8")
    (out/"proposed_iam_metrics.json").write_text(json.dumps(m,indent=2),encoding="utf-8")
    print(json.dumps(m,indent=2))

if __name__ == "__main__":
    main()
