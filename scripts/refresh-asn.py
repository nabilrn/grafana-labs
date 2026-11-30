#!/usr/bin/env python3
"""Refresh a local ASN-name lookup from bgp.tools; never sends client information."""
import csv
import io
import os
import re
import time
import tempfile
import urllib.request
from pathlib import Path

root = Path(__file__).resolve().parents[1]
dest = root / "vector/enrichment/asn.csv"
if dest.exists() and time.time() - dest.stat().st_mtime < 86400:
    with dest.open(encoding="utf-8", newline="") as source:
        if sum(1 for _ in csv.reader(source)) > 10000:
            print("ASN cache is fresh; skipped download.")
            raise SystemExit(0)
agent = os.environ.get("BGPTOOLS_USER_AGENT", "").strip()
if not agent:
    raise SystemExit("Set BGPTOOLS_USER_AGENT to an identifying project name and your contact email; see https://bgp.tools/kb/api")
request = urllib.request.Request("https://bgp.tools/asns.csv", headers={"User-Agent": agent})
with urllib.request.urlopen(request, timeout=45) as response:
    raw = response.read(32 * 1024 * 1024 + 1)
if len(raw) > 32 * 1024 * 1024:
    raise SystemExit("ASN export exceeds configured size limit; existing cache unchanged.")
rows = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
if not {"asn", "name"} <= set(rows.fieldnames or []):
    raise SystemExit("Unexpected ASN CSV schema; existing cache unchanged.")
names = {}
for row in rows:
    asn = row["asn"].strip().upper()
    name = row["name"].strip()
    if re.fullmatch(r"AS[0-9]{1,10}", asn) and name and len(name) <= 300:
        names[asn] = name
if len(names) < 10000:
    raise SystemExit("Unexpectedly small ASN export; existing cache unchanged.")
# Reserved documentation ASN for deterministic synthetic integration test.
names["AS64500"] = "Documentation network (synthetic)"
dest.parent.mkdir(parents=True, exist_ok=True)
tmp = None
try:
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="", dir=dest.parent, delete=False) as out:
        tmp = Path(out.name)
        writer = csv.writer(out)
        writer.writerow(["asn", "name"])
        writer.writerows(sorted(names.items()))
    tmp.chmod(0o644)
    tmp.replace(dest)
finally:
    if tmp is not None and tmp.exists():
        tmp.unlink()
print(f"Updated {len(names)} ASN names from bgp.tools; restart Vector to reload.")
