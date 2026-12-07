#!/usr/bin/env python3
import argparse, csv, json
from collections import Counter
from pathlib import Path

def count_checkov(path):
    if not path.exists():
        return 0
    try: data = json.loads(path.read_text(encoding="utf-8"))
    except: return 0
    docs = data if isinstance(data,list) else [data]
    return sum(len(((d.get("results") or {}).get("failed_checks") or []))
               for d in docs if isinstance(d,dict))

def count_trivy(path):
    if not path.exists():
        return 0
    try: data = json.loads(path.read_text(encoding="utf-8"))
    except: return 0
    return sum(len(r.get("Misconfigurations") or []) for r in (data.get("Results") or []))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("batch_dir")
    args = ap.parse_args()
    d = Path(args.batch_dir)
    manifest = list(csv.DictReader((d/"manifest.csv").open(encoding="utf-8")))
    rows = []
    for r in manifest:
        if r["status"] != "ok": continue
        sd = Path(r["scan_dir"])
        rows.append({
            "repo": r["repo"], "commit": r["commit"],
            "checkov_failed_findings": count_checkov(sd/"checkov.json"),
            "trivy_failed_findings": count_trivy(sd/"trivy.json"),
        })
    out = d/"summary.csv"
    with out.open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=rows[0].keys() if rows else ["repo","commit","checkov_failed_findings","trivy_failed_findings"])
        w.writeheader(); w.writerows(rows)
    print(f"Successful repositories: {len(rows)}")
    print(f"Checkov findings: {sum(r['checkov_failed_findings'] for r in rows)}")
    print(f"Trivy findings: {sum(r['trivy_failed_findings'] for r in rows)}")
    print(f"Wrote {out}")

if __name__ == "__main__":
    main()
