#!/usr/bin/env python3
"""Check that the retained data and implementation files match the recorded SHA-256 hashes."""
import hashlib, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
expected = json.loads((ROOT / "reproducibility" / "protected_files_sha256.json").read_text(encoding="utf-8"))
bad = 0
for rel, digest in expected.items():
    p = ROOT / rel
    actual = hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None
    if actual != digest:
        bad += 1
        print("MISMATCH" if p.exists() else "MISSING", rel)
print(f"{len(expected) - bad}/{len(expected)} files match")
sys.exit(1 if bad else 0)
