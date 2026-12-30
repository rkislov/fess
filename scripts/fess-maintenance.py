#!/usr/bin/env python3
"""Online SQLite snapshots and verified, SIEM-aware log rotation for FESS."""
import argparse
import datetime as dt
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time

# Only these append-only streams participate. The audit trail and XDP history
# have separate lifecycles. WAF annotations can change, so recheck each row.
STREAMS = {"proxy_access_logs": "export_proxy_logs", "waf_logs": "export_waf_logs",
           "malware_scan_logs": None}
RESERVE = 512 * 1024**2
BATCH = 4096
CHUNK = 256


def require_space(folder, extra=0):
    if shutil.disk_usage(folder).free < RESERVE + extra:
        raise RuntimeError("Insufficient disk space for safe maintenance")


def sync_dir(folder):
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(tmp, target):
    # Publish only a fully verified file. Never overwrite another archive.
    with tmp.open("rb") as f:
        os.fsync(f.fileno())
    os.link(tmp, target)
    sync_dir(target.parent)


def digest(stream):
    h = hashlib.sha256()
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        h.update(block)
    return h.digest()


def snapshot(db, folder):
    size = db.execute("PRAGMA page_count").fetchone()[0] * db.execute("PRAGMA page_size").fetchone()[0]
    require_space(folder, size + size // 4)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    target = folder / ("fess-" + stamp + ".db.zst")
    with tempfile.TemporaryDirectory(dir=folder) as work:
        raw = Path(work) / "snapshot.db"
        packed = Path(work) / "snapshot.zst"
        deadline = time.monotonic() + 900

        def progress(status, remaining, total):
            if time.monotonic() > deadline:
                raise TimeoutError("SQLite snapshot timed out")

        copy = sqlite3.connect(raw)
        try:
            # Pin a single WAL snapshot. Without a read transaction each
            # concurrent gateway commit can restart a long incremental backup.
            db.execute("BEGIN")
            try:
                db.backup(copy, pages=4096, progress=progress)
            finally:
                db.rollback()
            if copy.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                raise RuntimeError("SQLite snapshot failed quick_check")
        finally:
            copy.close()
        require_space(folder, size // 4)
        subprocess.run(["zstd", "-q", "-1", "-T1", "--check", "-o", packed, raw], check=True)
        with raw.open("rb") as f:
            expected = digest(f)
        with subprocess.Popen(["zstd", "-qdc", packed], stdout=subprocess.PIPE) as dec:
            with dec.stdout:
                actual = digest(dec.stdout)
            if dec.wait() or actual != expected:
                raise RuntimeError("Snapshot verification failed")
        publish(packed, target)
    print("Verified", target.name, target.stat().st_size, "bytes", flush=True)
    return target


def watermark(db, table):
    flag = STREAMS[table]
    newest = db.execute("SELECT COALESCE(MAX(id),0) FROM " + table).fetchone()[0]
    if flag:
        enabled, export = db.execute("SELECT enabled," + flag +
                                     " FROM siem_export_settings WHERE singleton='global'").fetchone()
        if enabled and export:
            row = db.execute("SELECT last_id FROM siem_export_cursors WHERE stream=?", (table,)).fetchone()
            return min(newest, row[0] if row else 0)
    return newest


def archive(folder, table, columns, rows):
    # Keep column names in the file, including any fields added in later versions.
    content = b"".join((json.dumps(dict(zip(columns, row)), separators=(",", ":"),
                                   ensure_ascii=False) + "\n").encode() for row in rows)
    tag = hashlib.sha256(content).hexdigest()
    target = folder / f"{table}-{rows[0][0]}-{rows[-1][0]}-{tag}.jsonl.gz"
    if target.exists():
        if target.is_symlink() or not target.is_file():
            raise RuntimeError("Unexpected archive path")
        with gzip.open(target, "rb") as f:
            if digest(f).hex() != tag:
                raise RuntimeError("Existing archive differs from source")
        sync_dir(folder)
        return
    require_space(folder, len(content))
    with tempfile.TemporaryDirectory(dir=folder) as work:
        tmp = Path(work) / "batch.gz"
        with gzip.open(tmp, "wb", compresslevel=3) as out:
            out.write(content)
        with gzip.open(tmp, "rb") as f:
            if digest(f).hex() != tag:
                raise RuntimeError("Archive verification failed")
        publish(tmp, target)


def rotate(db, folder, table, cutoff, limit):
    ceiling = watermark(db, table)
    last = total = 0
    for _ in range(limit):
        # Traverse by primary key, never OFFSET through rows being removed.
        cur = db.execute(f"SELECT * FROM {table} NOT INDEXED WHERE id>? AND id<=? "
                         "AND created_at<? ORDER BY id LIMIT ?", (last, ceiling, cutoff, BATCH))
        columns = [field[0] for field in cur.description]
        if columns[0] != "id":
            raise RuntimeError("Unexpected log schema")
        rows = cur.fetchall()
        if not rows:
            break
        archive(folder, table, columns, rows)
        # Keep writer locks short and avoid holding them during file I/O.
        for offset in range(0, len(rows), CHUNK):
            chunk = rows[offset:offset + CHUNK]
            ids = [row[0] for row in chunk]
            where = " WHERE id IN (" + ",".join("?" for _ in ids) + ")"
            with db:
                db.execute("BEGIN IMMEDIATE")
                current = db.execute("SELECT * FROM " + table + where + " ORDER BY id", ids).fetchall()
                if current != chunk or watermark(db, table) < ids[-1]:
                    raise RuntimeError("Records or SIEM cursor changed during rotation")
                if db.execute("DELETE FROM " + table + where, ids).rowcount != len(ids):
                    raise RuntimeError("Incomplete log rotation")
            total += len(ids)
        last = rows[-1][0]
        if len(rows) < BATCH:
            break
    print(table, "archived rows", total, flush=True)
    return total


def prune(folder, keep, archive_days):
    copies = sorted(p for p in folder.iterdir()
                    if re.fullmatch(r"fess-\d{8}T\d{12}Z\.db\.zst", p.name))
    for p in copies[:-keep]:
        p.unlink()
    if archive_days:
        oldest = time.time() - archive_days * 86400
        pattern = r"(" + "|".join(STREAMS) + r")-\d+-\d+-[a-f0-9]{64}\.jsonl\.gz"
        for p in folder.iterdir():
            if re.fullmatch(pattern, p.name) and p.lstat().st_mtime < oldest:
                p.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup-only", action="store_true", help="create a snapshot without rotation or pruning")
    parser.add_argument("--dry-run", action="store_true", help="count eligible rows without changing files")
    args = parser.parse_args()
    if os.getenv("FESS_DB", "sqlite") != "sqlite":
        parser.error("requires FESS_DB=sqlite")
    data = Path(os.getenv("FESS_DATA_DIR", "/var/lib/fess"))
    dbfile = Path(os.getenv("FESS_DATABASE_URL") or os.getenv("POSTGRES_DSN") or data / "fess.db")
    folder = Path(os.getenv("FESS_MAINTENANCE_DIR", "/var/lib/fess-maintenance"))
    days = int(os.getenv("FESS_LOG_DAYS", "30"))
    keep = int(os.getenv("FESS_SNAPSHOT_KEEP", "3"))
    archive_days = int(os.getenv("FESS_ARCHIVE_DAYS", "0"))
    limit = int(os.getenv("FESS_BATCH_LIMIT", "256"))
    if days < 1 or keep < 1 or archive_days < 0 or limit < 1:
        parser.error("invalid retention or batch limit")
    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    os.umask(0o077)
    if not dbfile.is_absolute() or not folder.is_absolute():
        parser.error("use absolute SQLite and archive paths")
    if not args.dry_run:
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        if folder.is_symlink() or folder.stat().st_uid != os.geteuid() or folder.stat().st_mode & 0o077:
            parser.error("archive directory must be private and owned by the service user")
        lock = (folder / ".lock").open("a")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    mode = "ro" if args.dry_run else "rw"
    db = sqlite3.connect(dbfile.as_uri() + "?mode=" + mode, uri=True, timeout=5)
    try:
        db.execute("PRAGMA foreign_keys=ON")
        if not args.dry_run and db.execute("PRAGMA journal_mode").fetchone()[0] != "wal":
            parser.error("maintenance requires a FESS SQLite database in WAL mode")
        if args.dry_run:
            for table in STREAMS:
                rows = db.execute(f"SELECT COUNT(*) FROM {table} WHERE id<=? AND created_at<?",
                                  (watermark(db, table), cutoff)).fetchone()[0]
                print(table, "eligible rows", rows)
            return
        snapshot(db, folder)
        if not args.backup_only:
            for table in STREAMS:
                rotate(db, folder, table, cutoff, limit)
            prune(folder, keep, archive_days)
    finally:
        db.close()
        if not args.dry_run:
            lock.close()


if __name__ == "__main__":
    main()
