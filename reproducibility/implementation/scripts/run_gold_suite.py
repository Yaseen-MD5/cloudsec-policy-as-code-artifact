#!/usr/bin/env python3
import argparse, json, shutil, subprocess, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def run(c, cwd=None):
    return subprocess.run(c, cwd=cwd, text=True, capture_output=True)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", default=str(ROOT/"gold_suite"))
    ap.add_argument("--out", default=str(ROOT/"results"/"gold"/"before"))
    args = ap.parse_args()
    suite, out = Path(args.suite), Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    scenarios = sorted([p for p in suite.iterdir() if p.is_dir()])
    for s in scenarios:
        print(f"\n=== {s.name} ===")
        od = out/s.name
        od.mkdir(parents=True, exist_ok=True)

        init = run(["terraform","init","-backend=false","-input=false"], cwd=s)
        (od/"terraform_init.txt").write_text(init.stdout+"\n"+init.stderr, encoding="utf-8")
        val = run(["terraform","validate","-no-color"], cwd=s)
        (od/"terraform_validate.txt").write_text(val.stdout+"\n"+val.stderr, encoding="utf-8")

        plan = run(["terraform","plan","-refresh=false","-input=false","-out=tfplan","-no-color"], cwd=s)
        (od/"terraform_plan.txt").write_text(plan.stdout+"\n"+plan.stderr, encoding="utf-8")

        if plan.returncode == 0:
            show = run(["terraform","show","-json","tfplan"], cwd=s)
            (od/"tfplan.json").write_text(show.stdout, encoding="utf-8")

            opa = run([
                "opa","eval","--format","pretty",
                "--data",str(ROOT/"policies"/"terraform_security.rego"),
                "--input",str(od/"tfplan.json"),
                "data.cloudsec.terraform.deny"
            ])
            (od/"opa.txt").write_text(opa.stdout+"\n"+opa.stderr, encoding="utf-8")

        scan = run(["python3",str(ROOT/"scripts"/"scan_target.py"),str(s),str(od/"scanners"),"--label",s.name])
        (od/"scan_wrapper.txt").write_text(scan.stdout+"\n"+scan.stderr, encoding="utf-8")
        print(f"validate={val.returncode} plan={plan.returncode}")

if __name__ == "__main__":
    main()
