#!/usr/bin/env python3
import argparse, csv, json, shutil, subprocess, tempfile, time
from pathlib import Path

def cmd(c, cwd=None):
    return subprocess.run(c, cwd=cwd, text=True, capture_output=True)

def unique_repos(dataset):
    seen, repos = set(), []
    for line in Path(dataset).read_text(encoding="utf-8").splitlines():
        repo = line.strip()
        if repo and "/" in repo and repo not in seen:
            seen.add(repo)
            repos.append(repo)
    return repos

def main():
    ap = argparse.ArgumentParser(description="Shallow-clone and scan real-world repos one at a time.")
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--limit", type=int, default=50,
                    help="Number of unique repos. Use 0 for all available entries.")
    ap.add_argument("--offset", type=int, default=0)
    args = ap.parse_args()

    root = Path(__file__).resolve().parents[1]
    scanner = root/"scripts"/"scan_target.py"
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)

    repos = unique_repos(args.dataset)
    repos = repos[args.offset:]
    if args.limit > 0:
        repos = repos[:args.limit]

    manifest_path = out/"manifest.csv"
    fields = ["repo","status","commit","clone_seconds","scan_dir","error"]

    existing = {}
    if manifest_path.exists():
        with manifest_path.open(newline="", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                existing[r["repo"]] = r

    rows = list(existing.values())

    for i, repo in enumerate(repos, 1):
        if repo in existing and existing[repo].get("status") == "ok":
            print(f"[{i}/{len(repos)}] SKIP completed {repo}")
            continue

        safe = repo.replace("/", "__")
        scan_dir = out/"scans"/safe
        scan_dir.mkdir(parents=True, exist_ok=True)
        row = {"repo": repo, "status": "failed", "commit": "", "clone_seconds": "",
               "scan_dir": str(scan_dir), "error": ""}

        with tempfile.TemporaryDirectory(prefix="cloudsec_repo_") as td:
            t0 = time.perf_counter()
            p = cmd(["git","clone","--depth","1","https://github.com/"+repo+".git", td+"/repo"])
            row["clone_seconds"] = round(time.perf_counter()-t0, 3)

            if p.returncode != 0:
                row["error"] = (p.stderr or "clone failed")[-1000:].replace("\n"," ")
            else:
                sha = cmd(["git","rev-parse","HEAD"], cwd=td+"/repo")
                row["commit"] = sha.stdout.strip()
                s = cmd(["python3", str(scanner), td+"/repo", str(scan_dir), "--label", repo])
                if s.returncode == 0:
                    row["status"] = "ok"
                else:
                    row["error"] = (s.stderr or s.stdout or "scan wrapper failed")[-1000:].replace("\n"," ")

        rows = [r for r in rows if r["repo"] != repo] + [row]
        with manifest_path.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fields)
            w.writeheader()
            w.writerows(rows)
        print(f"[{i}/{len(repos)}] {repo}: {row['status']}")

    print(f"Manifest: {manifest_path}")

if __name__ == "__main__":
    main()
