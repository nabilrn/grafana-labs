import datetime
import gzip
import io
import tempfile
import unittest
from pathlib import Path
from s3_poller import connect, initialize, scan_page, next_object, deliver, retry, batches, state

class FakeS3:
    def __init__(self):
        self.items = {}
        self.downloads = 0
    def add(self, key, modified, raw):
        self.items[key] = (modified, raw)
    def list_objects_v2(self, **args):
        keys = [k for k in sorted(self.items) if k.startswith(args["Prefix"]) and k > args.get("StartAfter", "")]
        return {"IsTruncated": len(keys) > 1, "Contents": [
            {"Key": k, "ETag": '"synthetic"', "Size": len(self.items[k][1]),
             "LastModified": datetime.datetime.fromtimestamp(self.items[k][0], datetime.timezone.utc)}
            for k in keys[:1]]}
    def get_object(self, **args):
        self.downloads += 1
        raw = self.items[args["Key"]][1]
        return {"Body": io.BytesIO(raw), "ContentLength": len(raw)}

class PollerTest(unittest.TestCase):
    def test_restart_late_key_and_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "checkpoint.db")
            db = connect(path)
            initialize(db, "fixture", "", 100, now=1000)
            s3 = FakeS3()
            s3.add("a-old", 800, b"old")
            s3.add("m-live", 990, gzip.compress(b'{"a":1}\n{"a":2}\n'))
            s3.add("z-live", 995, b'{"a":3}')
            self.assertFalse(scan_page(db, s3, 60, now=1000)[0])
            self.assertFalse(scan_page(db, s3, 60, now=1000)[0])
            db.close()
            db = connect(path)
            initialize(db, "fixture", "", 100, now=5000)
            self.assertEqual(state(db)["cursor"], "m-live")
            s3.add("b-late", 1001, b'{"a":4}\n')
            self.assertTrue(scan_page(db, s3, 60, now=1002)[0])
            while not scan_page(db, s3, 60, now=1003)[0]:
                pass
            self.assertEqual(db.execute("SELECT count(*) FROM objects").fetchone()[0], 3)
            row = next_object(db, now=1004)
            def fail(*args): raise OSError("synthetic failure")
            with self.assertRaises(OSError):
                deliver(db, s3, "fixture", "http://unused", row, send=fail)
            retry(db, row, now=1004)
            self.assertEqual(db.execute("SELECT done FROM objects WHERE key=?", (row["key"],)).fetchone()[0], 0)
            output = []
            while (row := next_object(db, now=2000)) is not None:
                deliver(db, s3, "fixture", "http://unused", row, send=lambda _, data: output.append(data))
            self.assertEqual(sum(data.count(b"\n") for data in output), 4)
            downloads = s3.downloads
            while not scan_page(db, s3, 60, now=1010)[0]:
                pass
            self.assertIsNone(next_object(db, now=2000))
            self.assertEqual(s3.downloads, downloads)
            db.close()

    def test_plain_and_gzip(self):
        raw = b'{"one":1}\r\n\n{"two":2}'
        expected = [b'{"one":1}\n{"two":2}\n']
        self.assertEqual(list(batches(raw)), expected)
        self.assertEqual(list(batches(gzip.compress(raw))), expected)
        with self.assertRaises(ValueError):
            list(batches(b"x" * 300000))

if __name__ == "__main__":
    unittest.main()
