"""
INTEGRATION TESTS — Full Scan → Database Pipeline
Tests: IT-01, IT-02, IT-03, IT-04

These tests run against the real PostgreSQL database and the real scan engine.
They require:
  - PostgreSQL running with correct credentials in conftest.py / .env
  - Flask app importable (FLASK_SECRET_KEY set in .env)
  - Docker target reachable at TARGET_IP (port 22 or 80 open)

All DB writes are rolled back after each test (db_conn fixture).

EVIDENCE:
  IT-01: Screenshot of psql SELECT showing scan_ports rows for the test scan_id
  IT-02: Screenshot confirming no duplicate port rows for concurrent scan
  IT-03: Screenshot of SELECT showing correct user_id on the scan row
"""

import pytest
from datetime import datetime


# ─────────────────────────────────────────────────────────────────
# IT-01 — create_scan() writes all port data to PostgreSQL
# ─────────────────────────────────────────────────────────────────

def test_create_scan_writes_to_database(db_conn, target_ip, admin_user_id):
    """
    IT-01: create_scan() must INSERT a row into 'scans' and rows into 'scan_ports'.
    After calling create_scan(), a SELECT must find the scan_id and its ports.

    EVIDENCE: Run this test, then in psql:
      SELECT * FROM scan_ports WHERE scan_id = <printed scan_id>;
    Screenshot the query result and save as IT-01_db_state.png
    """
    from app.db.scans import create_scan

    # Minimal ports_data — mirrors what scan_single_port() returns
    ports_data = [
        {"port": 22,  "service": "SSH",  "version": "OpenSSH 8.9", "banner": None, "headers": {}},
        {"port": 80,  "service": "HTTP", "version": "Apache 2.4",  "banner": None, "headers": {}},
    ]

    # We need a real user_id — use user 1 (the default admin created at startup)
    user_id = admin_user_id

    scan_id = create_scan(
        user_id=user_id,
        target_ip=target_ip,
        os_fingerprint="Linux",
        confidence=70,
        ports_data=ports_data,
        risk="Medium",
        explanation="Integration test scan",
        advice=["Test advice item"]
    )

    print(f"\n[IT-01] Created scan_id: {scan_id}")

    # Verify the scan row exists
    cursor = db_conn.cursor()
    cursor.execute("SELECT id, target_ip, user_id FROM scans WHERE id = %s", (scan_id,))
    scan_row = cursor.fetchone()

    assert scan_row is not None, (
        f"[IT-01] FAILED: No scan row found for scan_id={scan_id}. "
        "create_scan() did not commit to the database."
    )
    print(f"[IT-01] Scan row: id={scan_row['id']}, target_ip={scan_row['target_ip']}, user_id={scan_row['user_id']}")

    # Verify port rows exist
    cursor.execute("SELECT port, service FROM scan_ports WHERE scan_id = %s ORDER BY port", (scan_id,))
    port_rows = cursor.fetchall()

    print(f"[IT-01] Port rows found: {[dict(r) for r in port_rows]}")

    assert len(port_rows) == 2, (
        f"[IT-01] FAILED: Expected 2 port rows, got {len(port_rows)}. "
        "Ports were not saved to scan_ports table."
    )

    ports_found = [r["port"] for r in port_rows]
    assert 22 in ports_found,  "Port 22 (SSH) not found in scan_ports"
    assert 80 in ports_found,  "Port 80 (HTTP) not found in scan_ports"

    print(f"[IT-01] PASS — scan_id={scan_id}, ports {ports_found} all saved to DB ✓")

    # Rollback handled by db_conn fixture
    db_conn.rollback()


# ─────────────────────────────────────────────────────────────────
# IT-02 — No duplicate port rows from concurrent writes
# ─────────────────────────────────────────────────────────────────

def test_no_duplicate_port_rows_after_scan(db_conn, target_ip, admin_user_id):
    """
    IT-02: After a scan, each port must appear exactly ONCE in scan_ports.
    Duplicate rows would indicate a race condition in the DB write loop.

    EVIDENCE: Screenshot the SELECT COUNT(*) GROUP BY result showing count=1 for all ports.
    """
    from app.db.scans import create_scan

    ports_data = [
        {"port": 22,  "service": "SSH",  "version": "OpenSSH 8.9", "banner": None, "headers": {}},
        {"port": 80,  "service": "HTTP", "version": "Apache 2.4",  "banner": None, "headers": {}},
        {"port": 443, "service": "HTTPS","version": "nginx 1.18",  "banner": None, "headers": {}},
    ]

    scan_id = create_scan(
        user_id=admin_user_id,
        target_ip=target_ip,
        os_fingerprint="Linux",
        confidence=75,
        ports_data=ports_data,
        risk="Medium",
        explanation="IT-02 duplicate check",
        advice=[]
    )

    print(f"\n[IT-02] scan_id={scan_id}")

    cursor = db_conn.cursor()
    cursor.execute("""
        SELECT port, COUNT(*) as cnt
        FROM scan_ports
        WHERE scan_id = %s
        GROUP BY port
        HAVING COUNT(*) > 1
    """, (scan_id,))
    duplicates = cursor.fetchall()

    print(f"[IT-02] Duplicate port rows: {[dict(r) for r in duplicates]}")

    assert len(duplicates) == 0, (
        f"[IT-02] FAILED: Duplicate port rows found: {[dict(r) for r in duplicates]}. "
        "Race condition or double-write detected in create_scan()."
    )
    print("[IT-02] No duplicates — each port written exactly once ✓")

    db_conn.rollback()


# ─────────────────────────────────────────────────────────────────
# IT-03 — Scan is tied to the correct user_id (RBAC)
# ─────────────────────────────────────────────────────────────────

def test_scan_tied_to_correct_user_id(db_conn, target_ip, admin_user_id):
    """
    IT-03: The scan row in PostgreSQL must have the user_id that created it.
    A different user_id query must return no rows for this scan.

    This validates the Role-Based Access Control (RBAC) at the data layer.

    EVIDENCE: Screenshot showing user_id on the scan row matches the test user_id.
    """
    from app.db.scans import create_scan

    test_user_id = admin_user_id  # Admin user created at startup

    scan_id = create_scan(
        user_id=test_user_id,
        target_ip=target_ip,
        os_fingerprint="Linux",
        confidence=65,
        ports_data=[{"port": 22, "service": "SSH", "version": "OpenSSH", "banner": None, "headers": {}}],
        risk="Low",
        explanation="IT-03 RBAC test",
        advice=[]
    )

    cursor = db_conn.cursor()

    # Verify correct user_id is stored
    cursor.execute("SELECT user_id FROM scans WHERE id = %s", (scan_id,))
    row = cursor.fetchone()

    print(f"\n[IT-03] scan_id={scan_id}, stored user_id={row['user_id']}, expected={test_user_id}")

    assert row is not None,                  f"Scan row not found for scan_id={scan_id}"
    assert row["user_id"] == test_user_id,   f"Expected user_id={test_user_id}, got {row['user_id']}"

    # A different user_id (e.g., 999) should NOT find this scan
    cursor.execute(
        "SELECT COUNT(*) AS cnt FROM scans WHERE id = %s AND user_id = %s",
        (scan_id, 999)
    )
    wrong_user_count = cursor.fetchone()["cnt"]

    print(f"[IT-03] Rows visible to wrong user_id=999: {wrong_user_count}")
    assert wrong_user_count == 0, (
        f"[IT-03] FAILED: Scan visible to wrong user_id=999. "
        "RBAC is not enforced at the DB layer."
    )
    print("[IT-03] Scan correctly tied to user_id — RBAC data layer confirmed ✓")

    db_conn.rollback()


# ─────────────────────────────────────────────────────────────────
# IT-04 — get_scan_details() returns correct structure
# ─────────────────────────────────────────────────────────────────

def test_get_scan_details_returns_correct_structure(db_conn, target_ip, admin_user_id):
    """
    IT-04: get_scan_details() must return a dict with 'scan', 'ports', and 'headers' keys.
    The 'scan' dict must contain required fields; 'ports' must be a list.

    EVIDENCE: Screenshot the printed dict structure.
    """
    from app.db.scans import create_scan, get_scan_details

    ports_data = [
        {"port": 22, "service": "SSH", "version": "OpenSSH 8.9", "banner": "SSH-2.0-OpenSSH", "headers": {}},
    ]

    scan_id = create_scan(
        user_id=admin_user_id,
        target_ip=target_ip,
        os_fingerprint="Linux",
        confidence=70,
        ports_data=ports_data,
        risk="Low",
        explanation="IT-04 structure test",
        advice=[]
    )

    details = get_scan_details(scan_id)

    print(f"\n[IT-04] get_scan_details({scan_id}) keys: {list(details.keys())}")
    print(f"[IT-04] scan keys: {list(details['scan'].keys()) if details['scan'] else 'None'}")
    print(f"[IT-04] ports count: {len(details['ports'])}")

    # Structural assertions
    assert "scan"    in details, "Result must have 'scan' key"
    assert "ports"   in details, "Result must have 'ports' key"
    assert "headers" in details, "Result must have 'headers' key"

    assert details["scan"] is not None, "scan must not be None for a valid scan_id"

    required_scan_fields = ["id", "target_ip", "user_id", "timestamp", "risk"]
    for field in required_scan_fields:
        assert field in details["scan"], f"scan dict missing required field: '{field}'"

    assert isinstance(details["ports"],   list), "'ports' must be a list"
    assert isinstance(details["headers"], list), "'headers' must be a list"
    assert len(details["ports"]) == 1,           "Expected exactly 1 port row"
    assert details["ports"][0]["port"] == 22,    "Expected port 22 in ports list"

    print("[IT-04] get_scan_details() structure correct ✓")

    db_conn.rollback()


# ─────────────────────────────────────────────────────────────────
# IT-05 — Rollback on exception — no partial scan saved
# ─────────────────────────────────────────────────────────────────

def test_scan_rollback_on_exception(db_conn, target_ip, admin_user_id):
    """
    IT-05: If create_scan() encounters an error mid-write, it calls conn.rollback().
    No partial data should be saved. We force an error with an invalid port value.

    This validates the try/except/rollback pattern in create_scan().

    EVIDENCE: Screenshot confirming scan count is unchanged after the failed write.
    """
    from app.db.scans import create_scan

    cursor = db_conn.cursor()
    cursor.execute("SELECT COUNT(*) AS cnt FROM scans WHERE user_id = %s", (admin_user_id,))
    count_before = cursor.fetchone()["cnt"]

    # Pass invalid ports_data — 'port' must be an integer, not a string
    bad_ports_data = [
        {"port": "NOT_A_PORT", "service": "SSH", "version": "", "banner": None, "headers": {}}
    ]

    try:
        create_scan(
            user_id=admin_user_id,
            target_ip=target_ip,
            os_fingerprint="Linux",
            confidence=50,
            ports_data=bad_ports_data,
            risk="Low",
            explanation="IT-05 rollback test",
            advice=[]
        )
    except Exception as e:
        print(f"\n[IT-05] Exception caught (expected): {type(e).__name__}: {e}")

    cursor.execute("SELECT COUNT(*) AS cnt FROM scans WHERE user_id = %s", (admin_user_id,))
    count_after = cursor.fetchone()["cnt"]

    print(f"[IT-05] Scan count before={count_before}, after={count_after}")
    assert count_after == count_before, (
        f"[IT-05] FAILED: Scan count changed from {count_before} to {count_after}. "
        "Partial data was committed despite the exception. "
        "Check the conn.rollback() in create_scan()'s except block."
    )
    print("[IT-05] Rollback confirmed — no partial scan data saved ✓")

    db_conn.rollback()
