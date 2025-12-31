import sqlite3
from pathlib import Path

DB_PATH = Path("../workspace/audit_findings.db")


# -----------------------------
# DB SETUP
# -----------------------------
def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            finding_id TEXT,
            source_tool TEXT,
            title TEXT,
            severity TEXT,
            asset TEXT,
            description TEXT,
            evidence TEXT
        )
    """)

    conn.commit()
    conn.close()


# -----------------------------
# INSERT FINDINGS
# -----------------------------
def insert_findings(findings):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    for f in findings:
        cur.execute("""
            INSERT INTO findings (
                finding_id,
                source_tool,
                title,
                severity,
                asset,
                description,
                evidence
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            f["finding_id"],
            f["source_tool"],
            f["title"],
            f["severity"],
            f["asset"],
            f["description"],
            f["evidence"]
        ))

    conn.commit()
    conn.close()


# -----------------------------
# FETCH (FOR TESTING)
# -----------------------------
def fetch_all_findings():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.execute("SELECT finding_id, source_tool, severity, title FROM findings")
    rows = cur.fetchall()

    conn.close()
    return rows
