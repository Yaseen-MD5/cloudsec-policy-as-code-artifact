#!/usr/bin/env python3

import argparse
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path


def run(cmd, stdout_path=None):
    start = time.perf_counter()

    p = subprocess.run(
        cmd,
        text=True,
        capture_output=True
    )

    elapsed = time.perf_counter() - start

    if stdout_path:
        Path(stdout_path).write_text(
            p.stdout or "",
            encoding="utf-8"
        )

    return {
        "command": cmd,
        "returncode": p.returncode,
        "seconds": round(elapsed, 4),
        "stderr": p.stderr[-8000:] if p.stderr else ""
    }


def copy_terraform_files(source, destination):
    """
    Build a Terraform-only copy of the repository so both
    Checkov and Trivy evaluate the same IaC scope.
    """

    count = 0

    excluded_dirs = {
        ".git",
        ".terraform",
        ".terragrunt-cache",
        "node_modules",
        "__pycache__"
    }

    for src in source.rglob("*"):

        if not src.is_file():
            continue

        rel = src.relative_to(source)

        if any(part in excluded_dirs for part in rel.parts):
            continue

        name = src.name.lower()

        if not (
            name.endswith(".tf")
            or name.endswith(".tf.json")
            or name.endswith(".tfvars")
            or name.endswith(".tfvars.json")
        ):
            continue

        dst = destination / rel
        dst.parent.mkdir(parents=True, exist_ok=True)

        shutil.copy2(src, dst)
        count += 1

    return count


def valid_json(path):
    try:
        with Path(path).open(encoding="utf-8") as f:
            json.load(f)
        return True
    except Exception:
        return False


def main():

    ap = argparse.ArgumentParser()

    ap.add_argument("target")
    ap.add_argument("output_dir")
    ap.add_argument("--label", default=None)

    args = ap.parse_args()

    target = Path(args.target).resolve()
    out = Path(args.output_dir).resolve()

    out.mkdir(parents=True, exist_ok=True)

    label = args.label or target.name

    meta = {
        "label": label,
        "target": str(target),
        "terraform_files": 0,
        "tools": {}
    }

    with tempfile.TemporaryDirectory(
        prefix="cloudsec_tfonly_"
    ) as td:

        staging = Path(td)

        tf_count = copy_terraform_files(
            target,
            staging
        )

        meta["terraform_files"] = tf_count

        if tf_count == 0:

            meta["status"] = "no_terraform_files"

            (out / "meta.json").write_text(
                json.dumps(meta, indent=2),
                encoding="utf-8"
            )

            print(json.dumps(meta, indent=2))
            raise SystemExit(2)

        # -----------------------
        # CHECKOV
        # -----------------------

        checkov_result = run(
            [
                "checkov",
                "-d",
                str(staging),
                "--framework",
                "terraform",
                "-o",
                "json",
                "--compact"
            ],
            out / "checkov.json"
        )

        checkov_json_ok = valid_json(
            out / "checkov.json"
        )

        # Checkov normally returns 1 when security checks fail.
        checkov_success = (
            checkov_result["returncode"] in (0, 1)
            and checkov_json_ok
        )

        checkov_result["scan_success"] = checkov_success
        checkov_result["json_valid"] = checkov_json_ok

        meta["tools"]["checkov"] = checkov_result

        # -----------------------
        # TRIVY
        # -----------------------

        start = time.perf_counter()

        p = subprocess.run(
            [
                "trivy",
                "config",
                "--timeout",
                "30m",
                "-f",
                "json",
                "-o",
                str(out / "trivy.json"),
                str(staging)
            ],
            text=True,
            capture_output=True
        )

        trivy_json_ok = valid_json(
            out / "trivy.json"
        )

        trivy_success = (
            p.returncode == 0
            and trivy_json_ok
        )

        meta["tools"]["trivy"] = {
            "command": [
                "trivy",
                "config",
                "--timeout",
                "30m",
                "-f",
                "json",
                "-o",
                str(out / "trivy.json"),
                str(staging)
            ],
            "returncode": p.returncode,
            "seconds": round(
                time.perf_counter() - start,
                4
            ),
            "stderr": (
                p.stderr[-8000:]
                if p.stderr
                else ""
            ),
            "scan_success": trivy_success,
            "json_valid": trivy_json_ok
        }

        both_success = (
            checkov_success
            and trivy_success
        )

        meta["status"] = (
            "success"
            if both_success
            else "scanner_failure"
        )

        (out / "meta.json").write_text(
            json.dumps(meta, indent=2),
            encoding="utf-8"
        )

        print(json.dumps(meta, indent=2))

        if not both_success:
            raise SystemExit(2)


if __name__ == "__main__":
    main()
