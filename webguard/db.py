import os
import sqlite3
from contextlib import contextmanager

@contextmanager
def database_connection():
    conn = get_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
from datetime import datetime, timezone
from config import DATABASE_PATH

def get_connection():
    os.makedirs(os.path.dirname(DATABASE_PATH), exist_ok=True)
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_db():
    with database_connection() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT NOT NULL,
            started_at TEXT NOT NULL,
            finished_at TEXT,
            status TEXT NOT NULL DEFAULT 'running',
            pages_checked INTEGER NOT NULL DEFAULT 0,
            findings_count INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            severity TEXT NOT NULL,
            score REAL NOT NULL,
            url TEXT NOT NULL,
            description TEXT NOT NULL,
            evidence TEXT NOT NULL,
            remediation TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS app_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_time TEXT NOT NULL,
            source TEXT NOT NULL,
            level TEXT NOT NULL,
            message TEXT NOT NULL
        );
        """)
        conn.commit()

def create_scan(target):
    now = datetime.now(timezone.utc).isoformat()
    with database_connection() as conn:
        cur = conn.execute(
            "INSERT INTO scans(target, started_at, status) VALUES(?,?,?)",
            (target, now, "running")
        )
        conn.commit()
        return cur.lastrowid

def finish_scan(scan_id, pages, count, status="completed"):
    now = datetime.now(timezone.utc).isoformat()
    with database_connection() as conn:
        conn.execute(
            "UPDATE scans SET finished_at=?, status=?, pages_checked=?, findings_count=? WHERE id=?",
            (now, status, pages, count, scan_id)
        )
        conn.commit()

def save_findings(scan_id, findings):
    now = datetime.now(timezone.utc).isoformat()
    with database_connection() as conn:
        for item in findings:
            conn.execute("""
                INSERT INTO findings
                (scan_id,title,category,severity,score,url,description,evidence,remediation,created_at)
                VALUES(?,?,?,?,?,?,?,?,?,?)
            """, (
                scan_id, item["title"], item["category"], item["severity"],
                item["score"], item["url"], item["description"],
                item["evidence"], item["remediation"], now
            ))
        conn.commit()

def dashboard_data():
    with database_connection() as conn:
        scans = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 10").fetchall()
        findings = conn.execute("SELECT * FROM findings ORDER BY id DESC LIMIT 12").fetchall()
        counts = conn.execute(
            "SELECT severity, COUNT(*) AS total FROM findings GROUP BY severity"
        ).fetchall()
        total_scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        total_findings = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    return {
        "scans": [dict(x) for x in scans],
        "findings": [dict(x) for x in findings],
        "severity_counts": {x["severity"]: x["total"] for x in counts},
        "total_scans": total_scans,
        "total_findings": total_findings,
    }

def get_scan(scan_id):
    with database_connection() as conn:
        scan = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        findings = conn.execute(
            "SELECT * FROM findings WHERE scan_id=? ORDER BY score DESC, id DESC",
            (scan_id,)
        ).fetchall()
    return (dict(scan) if scan else None), [dict(x) for x in findings]

def add_log(source, level, message):
    now = datetime.now(timezone.utc).isoformat()
    with database_connection() as conn:
        conn.execute(
            "INSERT INTO app_logs(event_time,source,level,message) VALUES(?,?,?,?)",
            (now, source, level, message)
        )
        conn.commit()

def recent_logs(limit=100):
    with database_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM app_logs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(x) for x in rows]
