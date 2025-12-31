import sqlite3
import shutil
from pathlib import Path

DB_PATH = Path("../workspace/audit_findings.db")
BACKUP_PATH = Path("../workspace/audit_findings_backup.db")


def clean_duplicates():
    """Remove duplicate findings from the database."""

    # Backup the database first
    print(f"[*] Creating backup: {BACKUP_PATH}")
    shutil.copy2(DB_PATH, BACKUP_PATH)

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    # First, let's see what we have
    cur.execute("SELECT COUNT(*) FROM findings")
    old_count = cur.fetchone()[0]
    print(f"[*] Original records: {old_count}")

    # Show duplicates
    cur.execute("""
        SELECT finding_id, COUNT(*) as count 
        FROM findings 
        GROUP BY finding_id 
        HAVING COUNT(*) > 1
    """)

    duplicates = cur.fetchall()
    print(f"[*] Found {len(duplicates)} duplicate finding IDs")

    # Method 1: Keep only the first occurrence of each finding_id
    print("[*] Removing duplicates...")

    # Create a clean table with distinct records
    cur.execute("""
        CREATE TABLE findings_clean AS
        SELECT 
            MIN(id) as id,
            finding_id,
            source_tool,
            title,
            severity,
            asset,
            description,
            evidence
        FROM findings
        GROUP BY finding_id, title, asset, severity, description
        ORDER BY 
            CASE severity 
                WHEN 'Critical' THEN 1
                WHEN 'High' THEN 2
                WHEN 'Medium' THEN 3
                WHEN 'Low' THEN 4
                ELSE 5
            END,
            finding_id
    """)

    # Count cleaned records
    cur.execute("SELECT COUNT(*) FROM findings_clean")
    new_count = cur.fetchone()[0]

    # Replace the old table
    cur.execute("DROP TABLE findings")
    cur.execute("ALTER TABLE findings_clean RENAME TO findings")

    conn.commit()
    conn.close()

    print(f"[✓] Database cleaned successfully!")
    print(f"[✓] Records: {old_count} → {new_count}")
    print(f"[✓] Removed {old_count - new_count} duplicate records")
    print(f"[✓] Backup saved to: {BACKUP_PATH}")

    # Verify the cleanup
    verify_cleanup()

    return new_count


def verify_cleanup():
    """Verify that duplicates have been removed."""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    # Check for remaining duplicates
    cur.execute("""
        SELECT finding_id, COUNT(*) as count 
        FROM findings 
        GROUP BY finding_id 
        HAVING COUNT(*) > 1
    """)

    remaining_dups = cur.fetchall()

    if not remaining_dups:
        print("[✓] No duplicates remaining in database")

        # Show final records
        cur.execute("SELECT finding_id, title, severity, asset FROM findings ORDER BY finding_id")
        records = cur.fetchall()

        print("\n[✓] Final records in database:")
        print("-" * 80)
        print(f"{'ID':<12} {'Title':<40} {'Severity':<10} {'Asset':<20}")
        print("-" * 80)
        for fid, title, sev, asset in records:
            print(f"{fid:<12} {title[:38]:<40} {sev:<10} {asset:<20}")
    else:
        print(f"[!] Still found duplicates: {remaining_dups}")

    conn.close()


if __name__ == "__main__":
    clean_duplicates()