
import sqlite3
import json
from datetime import datetime

DATABASE = "mirror.db"


def init_db():
    connection = sqlite3.connect(DATABASE)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_date TEXT,
            risk_score INTEGER,
            risk_level TEXT,
            findings TEXT
        )
    """)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS github_scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_date TEXT,
            repository TEXT,
            files_checked INTEGER,
            finding_count INTEGER,
            status TEXT
        )
    """)

    connection.commit()
    connection.close()


def save_scan(risk_result):
    connection = sqlite3.connect(DATABASE)

    connection.execute("""
        INSERT INTO scan_history
        (scan_date, risk_score, risk_level, findings)
        VALUES (?, ?, ?, ?)
    """, (
        datetime.now().strftime("%d-%m-%Y %I:%M %p"),
        risk_result["score"],
        risk_result["level"],
        json.dumps(risk_result["findings"])
    ))

    connection.commit()
    connection.close()


def get_scan_history():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row

    scans = connection.execute("""
        SELECT * FROM scan_history
        ORDER BY id DESC
    """).fetchall()

    connection.close()

    return [dict(scan) for scan in scans]


def save_github_scan(result):
    connection = sqlite3.connect(DATABASE)

    connection.execute("""
        INSERT INTO github_scan_history
        (scan_date, repository, files_checked, finding_count, status)
        VALUES (?, ?, ?, ?, ?)
    """, (
        datetime.now().strftime("%d-%m-%Y %I:%M %p"),
        result.get("repository", "Unknown"),
        result.get("files_checked", 0),
        len(result.get("findings", [])),
        result.get("status", "error")
    ))

    connection.commit()
    connection.close()


def get_github_scan_history():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row

    scans = connection.execute("""
        SELECT * FROM github_scan_history
        ORDER BY id DESC
    """).fetchall()

    connection.close()

    return [dict(scan) for scan in scans]
