#!/usr/bin/env python3
"""Build a local endpoint allowlist from an approved OpenAPI JSON spec.
Never contacts a network or commits the output. Review the result before use.
"""
import argparse
import csv
import json
import os
import re
import tempfile
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("spec", type=Path, help="Approved local OpenAPI JSON file")
parser.add_argument("--host", required=True, help="Delivery hostname without scheme")
parser.add_argument("--prefix", default="", help="Optional API base path, e.g. /api")
parser.add_argument("--apply", action="store_true", help="Merge into ignored local CSV; default prints counts only")
args = parser.parse_args()
host = args.host.lower()
if not re.fullmatch(r"[a-z0-9.-]+", host):
    parser.error("Invalid host")
if args.prefix and not re.fullmatch(r"(?:/[A-Za-z0-9._~-]+)+/?", args.prefix):
    parser.error("Invalid prefix")
doc = json.loads(args.spec.read_text())
paths = doc.get("paths")
if not isinstance(paths, dict):
    parser.error("No OpenAPI paths object")
methods = {"GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS","TRACE"}
rows = {}
skipped = 0
for path, item in paths.items():
    if not isinstance(path, str) or not isinstance(item, dict):
        continue
    route = args.prefix.rstrip("/") + "/" + path.lstrip("/")
    route = re.sub(r"/\{[A-Za-z0-9_.-]+\}(?=/|$)", "/:id", route)
    if not re.fullmatch(r"/(?:[A-Za-z0-9._~-]+|:id)?(?:/(?:[A-Za-z0-9._~-]+|:id))*", route):
        skipped += 1
        continue
    for method in item:
        if method.upper() in methods:
            rows[(host, method.upper(), route)] = route
            # Browser preflight uses the same route even if not declared.
            rows[(host, "OPTIONS", route)] = route
print(f"Approved method/route candidates: {len(rows)}; skipped paths: {skipped}")
if not rows:
    parser.error("No eligible routes")
if not args.apply:
    print("Dry run only. Review the approved specification; pass --apply to merge locally.")
    raise SystemExit(0)
out = Path(__file__).resolve().parents[1] / "vector/enrichment/endpoints.csv"
if out.exists():
    with out.open(newline="") as f:
        for row in csv.DictReader(f):
            key = (row["host"], row["method"], row["path"])
            rows.setdefault(key, row["endpoint"])
fd, name = tempfile.mkstemp(dir=out.parent, prefix=".endpoints-")
try:
    with os.fdopen(fd, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["host","method","path","endpoint"])
        for key, endpoint in sorted(rows.items()):
            writer.writerow([*key, endpoint])
    os.replace(name, out)
finally:
    if os.path.exists(name):
        os.unlink(name)
print(f"Updated local ignored CSV: {len(rows)} total entries. Restart Vector after review.")
