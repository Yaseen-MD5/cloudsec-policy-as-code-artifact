#!/usr/bin/env python3
import argparse, csv, shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

TRANSFORMS = {
    "01_ebs_encryption": [
        ("encrypted         = false", "encrypted         = true", "Enable EBS encryption"),
    ],
    "02_public_ssh": [
        ('cidr_blocks = ["0.0.0.0/0"]', 'cidr_blocks = ["10.0.0.10/32"]', "Restrict first public CIDR occurrence", 1),
    ],
    "03_iam_wildcard": [
        ('Action   = "*"', 'Action   = ["ec2:DescribeInstances", "ec2:DescribeRegions"]', "Replace wildcard action"),
    ],
    "04_s3_public_access": [
        ("block_public_acls       = false", "block_public_acls       = true", "Block public ACLs"),
        ("block_public_policy     = false", "block_public_policy     = true", "Block public policies"),
        ("ignore_public_acls      = false", "ignore_public_acls      = true", "Ignore public ACLs"),
        ("restrict_public_buckets = false", "restrict_public_buckets = true", "Restrict public buckets"),
    ],
    "05_cloudtrail_validation": [
        ("enable_log_file_validation    = false", "enable_log_file_validation    = true", "Enable log file validation"),
    ],
    "06_s3_versioning": [
        ('status = "Suspended"', 'status = "Enabled"', "Enable S3 versioning"),
    ],
}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default=str(ROOT/"gold_suite"))
    ap.add_argument("--dst", default=str(ROOT/"gold_suite_remediated"))
    args = ap.parse_args()
    src, dst = Path(args.src), Path(args.dst)
    if dst.exists(): shutil.rmtree(dst)
    shutil.copytree(src, dst)

    logs = []
    for scenario, transforms in TRANSFORMS.items():
        p = dst/scenario/"main.tf"
        text = p.read_text(encoding="utf-8")
        for item in transforms:
            old,new,desc,*rest = item
            count = rest[0] if rest else -1
            before = text
            text = text.replace(old,new,count)
            logs.append({
                "scenario":scenario, "remediation":desc,
                "changed":"yes" if text != before else "no"
            })
        p.write_text(text, encoding="utf-8")

    out = dst/"remediation_log.csv"
    with out.open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=["scenario","remediation","changed"])
        w.writeheader(); w.writerows(logs)
    print(f"Created remediated suite: {dst}")
    print(f"Log: {out}")

if __name__ == "__main__":
    main()
