#!/usr/bin/env python3
import argparse, csv, json
from pathlib import Path

FIELDS = ["target","tool","rule_id","title","severity","file","resource"]

def load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return None

def checkov_rows(data, target):
    rows = []
    if not data:
        return rows
    docs = data if isinstance(data, list) else [data]
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        failed = (doc.get("results") or {}).get("failed_checks") or []
        for f in failed:
            rows.append({
                "target": target,
                "tool": "checkov",
                "rule_id": f.get("check_id",""),
                "title": f.get("check_name",""),
                "severity": f.get("severity") or "",
                "file": f.get("file_path",""),
                "resource": f.get("resource",""),
            })
    return rows

def trivy_rows(data, target):
    rows = []
    if not data:
        return rows
    for result in data.get("Results") or []:
        target_file = result.get("Target","")
        for m in result.get("Misconfigurations") or []:
            meta = m.get("CauseMetadata") or {}
            resource = meta.get("Resource") or ""
            rows.append({
                "target": target,
                "tool": "trivy",
                "rule_id": m.get("ID",""),
                "title": m.get("Title",""),
                "severity": m.get("Severity",""),
                "file": target_file,
                "resource": resource,
            })
    return rows

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scan_dir", help="Directory containing checkov.json and trivy.json")
    ap.add_argument("--target", default=None)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    d = Path(args.scan_dir)
    target = args.target or d.name
    rows = []
    rows += checkov_rows(load_json(d/"checkov.json"), target)
    rows += trivy_rows(load_json(d/"trivy.json"), target)

    out = Path(args.out) if args.out else d/"normalized_findings.csv"
    with out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rows)

    print(f"Wrote {len(rows)} findings -> {out}")

if __name__ == "__main__":
    main()
