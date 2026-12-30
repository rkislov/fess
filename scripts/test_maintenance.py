import base64
import gzip
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

script = Path(__file__).with_name("fess-maintenance.py")
spec = importlib.util.spec_from_file_location("maintenance", script)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class Maintenance(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "private"
        self.out.mkdir(mode=0o700)
        self.db = sqlite3.connect(self.root / "fess.db")
        self.addCleanup(self.db.close)
        self.db.execute("PRAGMA journal_mode=WAL")
        for sql in sorted((script.parent.parent / "db/sqlite").glob("*.sql")):
            self.db.executescript(sql.read_text())
        self.db.executescript("""
            INSERT INTO proxy_access_logs(created_at,path) VALUES
              ('2020-01-01','/first'),('2020-01-02','/second'),('2099-01-01','/keep');
            INSERT INTO waf_logs(request_id,action,created_at) VALUES ('old','block','2020-01-01');
            INSERT INTO malware_scan_logs(clean,created_at) VALUES (0,'2020-01-01');
            UPDATE siem_export_settings SET enabled=1,export_proxy_logs=1,export_waf_logs=1;
            UPDATE siem_export_cursors SET last_id=1 WHERE stream='proxy_access_logs';
        """)
        self.env = dict(PATH=os.environ["PATH"], FESS_DATA_DIR=str(self.root),
                        FESS_MAINTENANCE_DIR=str(self.out), FESS_SNAPSHOT_KEEP="1")

    def count(self, table="proxy_access_logs"):
        return self.db.execute("SELECT COUNT(*) FROM " + table).fetchone()[0]

    def test_live_snapshot_and_rotation(self):
        def run(*args):
            subprocess.run([sys.executable, script, *args], env=self.env, check=True)

        run("--dry-run")
        self.assertEqual(list(self.out.iterdir()), [])
        run("--backup-only")
        self.assertEqual(self.count(), 3)
        run()
        self.assertEqual(self.count(), 2)
        self.assertEqual(self.count("waf_logs"), 1)
        self.assertEqual(self.count("malware_scan_logs"), 0)
        snap, = self.out.glob("*.db.zst")
        self.assertEqual(snap.stat().st_mode & 0o777, 0o600)
        raw = self.root / "restore.db"
        raw.write_bytes(subprocess.check_output(["zstd", "-qdc", snap]))
        copy = sqlite3.connect(raw)
        self.addCleanup(copy.close)
        self.assertEqual(copy.execute("SELECT count(*) FROM proxy_access_logs").fetchone()[0], 3)
        log, = self.out.glob("proxy*.gz")
        with gzip.open(log, "rt") as f:
            self.assertEqual(json.loads(f.read())["path"], "/first")
        self.db.execute("UPDATE siem_export_cursors SET last_id=5")
        self.db.commit()
        run()
        self.assertEqual(self.count(), 1)
        self.assertEqual(self.count("waf_logs"), 0)
        self.assertEqual(len(list(self.out.glob("*.gz"))), 4)
        self.assertEqual(len(list(self.out.glob("*.db.zst"))), 1)
        m.prune(self.out, 1, 0)
        self.assertTrue(log.exists())
        os.utime(log, (1, 1))
        m.prune(self.out, 1, 90)
        self.assertFalse(log.exists())

    def test_no_deletion_on_failure_or_change(self):
        def run():
            m.rotate(self.db, self.out, "proxy_access_logs", "2021-01-01", 2)

        with patch.object(m, "publish", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                run()
        self.assertEqual(self.count(), 3)
        publish = m.publish

        def change(tmp, target):
            publish(tmp, target)
            self.db.execute("UPDATE proxy_access_logs SET path='/edited' WHERE id=1")
            self.db.commit()

        with patch.object(m, "publish", side_effect=change):
            with self.assertRaises(RuntimeError):
                run()
        self.assertEqual(self.count(), 3)
        self.db.execute("UPDATE proxy_access_logs SET path='/first' WHERE id=1")
        self.db.commit()
        log, = self.out.glob("*.gz")
        log.write_bytes(b"corrupt")
        with self.assertRaises(OSError):
            run()
        self.assertEqual(self.count(), 3)

    def test_lossless_invalid_text_and_blob(self):
        path = bytes([47, 255, 0, 192, 175])
        self.db.execute("UPDATE proxy_access_logs SET path=CAST(? AS TEXT), user_agent=?, "
                        "host='пример',client_ip=NULL WHERE id=1", (path, path))
        self.db.commit()
        self.assertEqual(m.rotate(self.db, self.out, "proxy_access_logs", "2021-01-01", 1), 1)
        log, = self.out.glob("*.gz")
        with gzip.open(log, "rt", encoding="utf-8") as f:
            row = json.loads(f.read())
        for col, kind in (("path", "text"), ("user_agent", "blob")):
            self.assertEqual(row[col]["sqlite_type"], kind)
            self.assertEqual(base64.b64decode(row[col]["base64"], validate=True), path)
        self.assertEqual(row["host"], "пример")
        self.assertIsNone(row["client_ip"])
        self.assertEqual(self.count(), 2)

    def test_lock_byte_page(self):
        for size in (512, 4096, 65536):
            index = (1 << 30) // size + 1
            empty = f"{index}|\n".encode()
            self.assertEqual(m.decode_page(empty, index, size), bytes(size))
            for line in (b"1|\n", b"1|FFFF\n", empty):
                with self.assertRaises(RuntimeError):
                    m.decode_page(line, 1, size)

    def test_streamed_wal(self):
        # The main file alone is stale until checkpoint. A restored snapshot
        # must include commits still in WAL and exclude uncommitted changes.
        other = sqlite3.connect(self.root / "fess.db")
        self.addCleanup(other.close)
        other.execute("INSERT INTO proxy_access_logs(path) VALUES ('/pending')")
        snap = m.snapshot(self.db, self.out, stream=True)
        raw = self.root / "stream.db"
        raw.write_bytes(subprocess.check_output(["zstd", "-qdc", snap]))
        restored = sqlite3.connect(raw)
        self.addCleanup(restored.close)
        self.assertEqual(restored.execute("PRAGMA quick_check").fetchall(), [("ok",)])
        self.assertEqual(restored.execute("SELECT COUNT(*) FROM proxy_access_logs").fetchone()[0], 3)
        self.assertEqual(restored.execute("SELECT action FROM waf_logs").fetchone(), ("block",))

    def test_snapshot_failure(self):
        real_digest = m.digest
        with patch.object(m, "digest", side_effect=lambda f: real_digest(f) if isinstance(f.name, int) else b"changed"):
            with self.assertRaises(RuntimeError):
                m.snapshot(self.db, self.out)
        self.assertEqual(list(self.out.iterdir()), [])
        with patch.object(m, "RESERVE", 2**62):
            with self.assertRaises(RuntimeError):
                m.snapshot(self.db, self.out)
        self.assertEqual(self.count(), 3)


if __name__ == "__main__":
    unittest.main()
