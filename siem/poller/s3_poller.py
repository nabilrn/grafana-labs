"""Read-only S3 discovery and bounded NDJSON delivery with a durable SQLite checkpoint."""
import gzip
import io
import logging
import os
import signal
import sqlite3
import threading
import time
import urllib.request
from contextlib import closing

LOG = logging.getLogger("s3-poller")
MAX_OBJECT = 32 * 1024 * 1024
MAX_EXPANDED = 128 * 1024 * 1024
MAX_LINE = 262144
MAX_BATCH = 262144
STOP = threading.Event()

def connect(path):
    db = sqlite3.connect(path, timeout=30)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA busy_timeout=30000")
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=FULL")
    return db

def initialize(db, bucket, prefix, lookback, now=None):
    now = time.time() if now is None else now
    with db:
        db.execute("""CREATE TABLE IF NOT EXISTS state (
          id INTEGER PRIMARY KEY CHECK(id=1), bucket TEXT NOT NULL, prefix TEXT NOT NULL,
          floor REAL NOT NULL, scan_started REAL NOT NULL DEFAULT 0,
          cursor TEXT NOT NULL DEFAULT '')""")
        db.execute("""CREATE TABLE IF NOT EXISTS objects (
          key TEXT NOT NULL, etag TEXT NOT NULL, modified REAL NOT NULL,
          done INTEGER NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0,
          retry_at REAL NOT NULL DEFAULT 0, PRIMARY KEY(key, etag))""")
        db.execute("CREATE INDEX IF NOT EXISTS pending ON objects(done,retry_at,modified)")
        db.execute("INSERT OR IGNORE INTO state(id,bucket,prefix,floor) VALUES(1,?,?,?)",
                   (bucket, prefix, now - lookback))
        row = db.execute("SELECT * FROM state WHERE id=1").fetchone()
        if (row["bucket"], row["prefix"]) != (bucket, prefix):
            raise RuntimeError("Checkpoint belongs to another bucket/prefix; use a separate state volume.")

def state(db):
    return db.execute("SELECT * FROM state WHERE id=1").fetchone()

def scan_page(db, s3, overlap, now=None):
    now = time.time() if now is None else now
    row = state(db)
    if not row["scan_started"]:
        with db:
            db.execute("UPDATE state SET scan_started=? WHERE id=1", (now,))
        row = state(db)
    args = {"Bucket": row["bucket"], "Prefix": row["prefix"], "MaxKeys": 1000}
    if row["cursor"]:
        args["StartAfter"] = row["cursor"]
    result = s3.list_objects_v2(**args)
    items = result.get("Contents", [])
    truncated = result.get("IsTruncated", False)
    if truncated and (not items or items[-1]["Key"] <= row["cursor"]):
        raise RuntimeError("S3 listing did not advance")
    candidates = []
    for item in items:
        modified = item["LastModified"].timestamp()
        if item.get("Size", 0) > 0 and modified >= row["floor"]:
            candidates.append((item["Key"], item["ETag"], modified))
    with db:
        before = db.total_changes
        db.executemany("INSERT OR IGNORE INTO objects(key,etag,modified) VALUES(?,?,?)", candidates)
        added = db.total_changes - before
        if truncated:
            db.execute("UPDATE state SET cursor=? WHERE id=1", (items[-1]["Key"],))
        else:
            # Use the start of the completed sweep, not its end. Keys inserted
            # behind the cursor are rediscovered by the next sweep.
            floor = max(row["floor"], row["scan_started"] - overlap)
            db.execute("UPDATE state SET floor=?,scan_started=0,cursor='' WHERE id=1", (floor,))
            # Only remove acknowledged identities older than the discovery window.
            db.execute("DELETE FROM objects WHERE done=1 AND modified<?", (floor,))
    return not truncated, len(items), added

def batches(raw):
    if len(raw) > MAX_OBJECT:
        raise ValueError("compressed object exceeds limit")
    stream = gzip.GzipFile(fileobj=io.BytesIO(raw)) if raw.startswith(b"\x1f\x8b") else io.BytesIO(raw)
    with stream:
        batch = bytearray()
        total = 0
        while True:
            line = stream.readline(MAX_LINE + 2)
            if not line:
                break
            total += len(line)
            if total > MAX_EXPANDED or len(line.rstrip(b"\r\n")) > MAX_LINE:
                raise ValueError("expanded object or line exceeds limit")
            if not line.strip():
                continue
            line = line.rstrip(b"\r\n") + b"\n"
            if batch and len(batch) + len(line) > MAX_BATCH:
                yield bytes(batch)
                batch.clear()
            batch.extend(line)
        if batch:
            yield bytes(batch)

def post(url, data):
    request = urllib.request.Request(url, data=data, headers={"Content-Type": "application/x-ndjson"}, method="POST")
    with urllib.request.urlopen(request, timeout=60) as response:
        if response.status != 200:
            raise RuntimeError("unexpected Vector status")

def next_object(db, now=None):
    now = time.time() if now is None else now
    return db.execute("SELECT * FROM objects WHERE done=0 AND retry_at<=? ORDER BY modified,key LIMIT 1",
                      (now,)).fetchone()

def deliver(db, s3, bucket, url, row, send=post):
    response = s3.get_object(Bucket=bucket, Key=row["key"], IfMatch=row["etag"])
    with closing(response["Body"]) as body:
        if response.get("ContentLength", 0) > MAX_OBJECT:
            raise ValueError("object exceeds limit")
        raw = body.read(MAX_OBJECT + 1)
    if len(raw) > MAX_OBJECT:
        raise ValueError("object exceeds limit")
    count = 0
    for batch in batches(raw):
        if STOP.is_set():
            raise InterruptedError("stopping")
        send(url, batch)
        count += batch.count(b"\n")
    # Advance only after all batches receive Vector HTTP success. A crash after
    # partial delivery may replay records; S3 itself is never modified.
    with db:
        db.execute("UPDATE objects SET done=1 WHERE key=? AND etag=?", (row["key"], row["etag"]))
    return count

def retry(db, row, now=None):
    now = time.time() if now is None else now
    delay = min(300, 2 ** min(row["attempts"] + 1, 9))
    with db:
        db.execute("UPDATE objects SET attempts=attempts+1,retry_at=? WHERE key=? AND etag=?",
                   (now + delay, row["key"], row["etag"]))

def error_code(exc):
    # No object keys, raw log contents, or credentials in operational logs.
    code = getattr(exc, "response", {}).get("Error", {}).get("Code")
    return code or type(exc).__name__

def worker(path, s3, bucket, url):
    db = connect(path)
    try:
        while not STOP.is_set():
            row = next_object(db)
            if row is None:
                STOP.wait(0.5)
                continue
            try:
                count = deliver(db, s3, bucket, url, row)
                LOG.info("object delivered events=%d", count)
            except Exception as exc:
                retry(db, row)
                LOG.warning("delivery failed code=%s attempt=%d; retained for retry",
                            error_code(exc), row["attempts"] + 1)
    finally:
        db.close()

def main():
    import boto3
    from botocore.config import Config
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    bucket = os.environ.get("S3_BUCKET", "").strip()
    prefix = os.environ.get("S3_PREFIX", "")
    if not bucket or bucket.startswith("s3://"):
        raise SystemExit("Set S3_BUCKET to the approved bucket name (without s3://).")
    interval = max(5, int(os.environ.get("S3_POLL_INTERVAL", "30")))
    lookback = max(0, int(os.environ.get("S3_INITIAL_LOOKBACK_SECONDS", "900")))
    overlap = max(60, int(os.environ.get("S3_DISCOVERY_OVERLAP_SECONDS", "300")))
    page_delay = max(0.05, float(os.environ.get("S3_LIST_PAGE_DELAY", "0.25")))
    url = os.environ.get("VECTOR_URL", "http://vector:8686/siem")
    path = os.environ.get("CHECKPOINT_DB", "/state/checkpoint.sqlite3")
    region = os.environ.get("AWS_REGION", "ap-southeast-3")
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: STOP.set())
    cfg = Config(connect_timeout=5, read_timeout=30, retries={"mode": "standard", "max_attempts": 3})
    session = boto3.session.Session(region_name=region)
    scanner = session.client("s3", config=cfg)
    downloader = session.client("s3", config=cfg)
    db = connect(path)
    initialize(db, bucket, prefix, lookback)
    thread = threading.Thread(target=worker, args=(path, downloader, bucket, url), daemon=True)
    thread.start()
    LOG.info("read-only S3 poller started interval=%ss initial_lookback=%ss", interval, lookback)
    pages = listed = discovered = 0
    try:
        while not STOP.is_set():
            if not thread.is_alive():
                raise RuntimeError("delivery worker stopped")
            try:
                finished, count, added = scan_page(db, scanner, overlap)
                pages += 1
                listed += count
                discovered += added
                if finished:
                    pending = db.execute("SELECT count(*) FROM objects WHERE done=0").fetchone()[0]
                    LOG.info("discovery sweep complete pages=%d listed=%d new=%d pending=%d",
                             pages, listed, discovered, pending)
                    pages = listed = discovered = 0
                    STOP.wait(interval)
                else:
                    STOP.wait(page_delay)
            except Exception as exc:
                LOG.warning("discovery failed code=%s; checkpoint retained", error_code(exc))
                STOP.wait(interval)
    finally:
        STOP.set()
        thread.join(timeout=55)
        db.close()

if __name__ == "__main__":
    main()
