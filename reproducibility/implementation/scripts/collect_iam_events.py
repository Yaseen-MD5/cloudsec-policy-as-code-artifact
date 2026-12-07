#!/usr/bin/env python3
import argparse, boto3, json
from datetime import datetime, timedelta, timezone
from pathlib import Path

SOURCE_PREFIX = {
    "ec2.amazonaws.com": "ec2",
    "iam.amazonaws.com": "iam",
    "monitoring.amazonaws.com": "cloudwatch",
    "sts.amazonaws.com": "sts",
}

def parse_time(s):
    return datetime.fromisoformat(s.replace("Z","+00:00"))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workload", required=True)
    ap.add_argument("--out", default="results/iam/cloudtrail_events.json")
    args = ap.parse_args()

    workload = json.loads(Path(args.workload).read_text(encoding="utf-8"))
    start = parse_time(workload["start_time"]) - timedelta(minutes=5)
    end   = parse_time(workload["end_time"]) + timedelta(minutes=15)
    role_name = workload["role_arn"].split("/")[-1]
    session_name = workload["session_name"]

    ct = boto3.client("cloudtrail", region_name=workload["region"])
    token = None
    selected = []

    while True:
        kw = dict(StartTime=start, EndTime=end, MaxResults=50)
        if token: kw["NextToken"] = token
        resp = ct.lookup_events(**kw)
        for wrapper in resp.get("Events", []):
            try:
                e = json.loads(wrapper["CloudTrailEvent"])
            except Exception:
                continue
            arn = ((e.get("userIdentity") or {}).get("arn") or "")
            issuer = ((((e.get("userIdentity") or {}).get("sessionContext") or {})
                       .get("sessionIssuer") or {}).get("userName") or "")
            if (role_name in arn and session_name in arn) or issuer == role_name:
                src = e.get("eventSource","")
                prefix = SOURCE_PREFIX.get(src)
                action = f"{prefix}:{e.get('eventName')}" if prefix else None
                selected.append({
                    "eventTime": e.get("eventTime"),
                    "eventSource": src,
                    "eventName": e.get("eventName"),
                    "mappedIamAction": action,
                    "awsRegion": e.get("awsRegion"),
                    "readOnly": e.get("readOnly"),
                    "userArn": arn,
                })
        token = resp.get("NextToken")
        if not token: break

    selected.sort(key=lambda x: x.get("eventTime") or "")
    p = Path(args.out)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(selected, indent=2), encoding="utf-8")
    print(f"Collected {len(selected)} role events -> {p}")
    for e in selected:
        print(e["eventTime"], e["mappedIamAction"])

if __name__ == "__main__":
    main()
