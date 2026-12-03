#!/usr/bin/env python3
"""Download public ipverse ASN metadata (CC0); no customer IP or logs leave the host."""
import argparse
import csv
import json
import os
import tempfile
import time
import urllib.request
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("--force", action="store_true")
parser.add_argument("--input", type=Path, help="Use a locally approved as.json snapshot")
args = parser.parse_args()
dest = Path(__file__).resolve().parent / "enrichment/asn.csv"
if not args.force and not args.input and dest.exists() and time.time() - dest.stat().st_mtime < 86400:
    print("ASN metadata already fresh; use --force to refresh.")
    raise SystemExit(0)
limit = 256 * 1024 * 1024
if args.input:
    with args.input.open("rb") as source:
        raw = source.read(limit + 1)
else:
    url = "https://raw.githubusercontent.com/ipverse/as-metadata/master/as.json"
    request = urllib.request.Request(url, headers={"User-Agent": "grafana-labs-siem-enrichment/1"})
    with urllib.request.urlopen(request, timeout=120) as source:
        raw = source.read(limit + 1)
if len(raw) > limit:
    raise SystemExit("Dataset too large; previous cache unchanged.")
data = json.loads(raw)
if not isinstance(data, list):
    raise SystemExit("Unexpected ipverse JSON format")
rows = {}
for entry in data:
    if not isinstance(entry, dict):
        continue
    asn = entry.get("asn")
    m = entry.get("metadata") or {}
    if not isinstance(asn, int) or not 0 <= asn <= 4294967295 or not isinstance(m, dict):
        continue
    name = str(m.get("description") or m.get("handle") or "Unknown organization")[:300]
    country = str(m.get("countryCode") or "XX").upper()
    if len(country) != 2 or not country.isascii() or not country.isalpha():
        country = "XX"
    rows[asn] = (name, country, str(m.get("category") or "unknown"), str(m.get("networkRole") or "unknown"))
if len(rows) < 10000:
    raise SystemExit("Unexpectedly small dataset; previous cache unchanged.")
dest.parent.mkdir(parents=True, exist_ok=True)
tmp = None
try:
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="", dir=dest.parent, suffix=".tmp", delete=False) as out:
        tmp = Path(out.name)
        writer = csv.writer(out)
        writer.writerow(["asn", "name", "registration_country", "category", "network_role"])
        for asn, fields in sorted(rows.items()):
            writer.writerow([asn, *fields])
    os.chmod(tmp, 0o644)
    tmp.replace(dest)
finally:
    if tmp and tmp.exists():
        tmp.unlink()
print(f"Updated {len(rows)} ASN records; restart only the SIEM Vector service.")
