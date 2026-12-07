"""Local-only read-only sample of recent Akamai paths using the existing poller credentials.

Output contains candidate route names, which may still be sensitive. Do not share
or commit it. No S3 writes, checkpoint mutations, log replay or automatic approval.
Run via stdin in the running poller container.
"""
import collections
import gzip
import io
import json
import os
import re
import sqlite3
import sys
from contextlib import closing
from urllib.parse import urlsplit

import boto3

MAX_COMPRESSED = 2 * 1024 * 1024
MAX_EXPANDED = 8 * 1024 * 1024
MAX_LINE = 262144
MAX_OBJECTS = 20
MAX_RECORDS = 20000
counts = collections.Counter()
blocked = collections.Counter()
skipped = 0
read = 0
records = 0

def candidate(path):
    if not isinstance(path, str) or len(path) > 2048 or not path.startswith("/"):
        return None
    path = path.split("?", 1)[0].split("#", 1)[0]
    out = []
    for segment in path.split("/")[1:]:
        if not segment:
            continue
        if re.fullmatch(r"[0-9]+", segment) or re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", segment):
            out.append(":id")
        elif len(segment) > 32 or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,31}", segment) or re.fullmatch(r"[a-fA-F0-9]{16,}", segment) or re.search(r"\d{5,}", segment):
            out.append(":segment")
        else:
            out.append(segment)
        if len(out) == 8:
            if len(path.split("/")) > 9:
                out.append(":tail")
            break
    return "/" + "/".join(out)

db_path = os.environ.get("CHECKPOINT_DB", "/state/checkpoint.sqlite3")
bucket = os.environ.get("S3_BUCKET", "")
prefix = os.environ.get("S3_PREFIX", "")
with closing(sqlite3.connect("file:" + db_path + "?mode=ro", uri=True, timeout=5)) as db:
    state = db.execute("SELECT bucket,prefix FROM state WHERE id=1").fetchone()
    if state != (bucket, prefix):
        sys.exit("Checkpoint bucket/prefix mismatch; nothing read.")
    rows = db.execute("SELECT key,etag FROM objects WHERE done=1 ORDER BY modified DESC LIMIT ?", (MAX_OBJECTS,)).fetchall()
s3 = boto3.client("s3")
for key, etag in rows:
    if records >= MAX_RECORDS:
        break
    try:
        response = s3.get_object(Bucket=bucket, Key=key, IfMatch=etag)
        with closing(response["Body"]) as body:
            if response.get("ContentLength", 0) > MAX_COMPRESSED:
                skipped += 1
                continue
            raw = body.read(MAX_COMPRESSED + 1)
        if len(raw) > MAX_COMPRESSED:
            skipped += 1
            continue
        with (gzip.GzipFile(fileobj=io.BytesIO(raw)) if raw.startswith(b"\x1f\x8b") else io.BytesIO(raw)) as stream:
            expanded = 0
            while records < MAX_RECORDS:
                line = stream.readline(MAX_LINE + 2)
                if not line:
                    break
                expanded += len(line)
                if expanded > MAX_EXPANDED or len(line) > MAX_LINE:
                    break
                try:
                    data = json.loads(line)
                    if not isinstance(data, dict):
                        continue
                    http = data.get("httpMessage")
                    attack = data.get("attackData")
                    if not isinstance(http, dict) or not isinstance(attack, dict):
                        continue
                    host = str(http.get("host", "")).lower()
                    method = str(http.get("method", "")).upper()
                    route = candidate(http.get("path"))
                    if route is None or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", host) or not re.fullmatch(r"[A-Z]{1,12}", method):
                        continue
                    item = (host, method, route)
                    counts[item] += 1
                    if str(attack.get("appliedAction", "")).lower() in ("deny", "block"):
                        blocked[item] += 1
                    records += 1
                except (ValueError, TypeError):
                    continue
        read += 1
    except Exception:
        skipped += 1
print(f"Local candidate sample: {read}/{len(rows)} recent objects, {records} matched records, {skipped} skipped.")
print("HOST\tMETHOD\tCANDIDATE PATH\tEVENTS\tBLOCKED")
for (host, method, route), n in counts.most_common(30):
    print(f"{host}\t{method}\t{route}\t{n}\t{blocked[(host, method, route)]}")
print("Review candidates locally before adding approved routes to endpoints.csv. This is a sample, not a full ranking.")
