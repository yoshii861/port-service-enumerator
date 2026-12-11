"""
TM470 — Shared pytest fixtures for all test modules.

SETUP BEFORE RUNNING:
    1. Update TARGET_IP to your Docker lab VM's IP:
       docker inspect scan_target | grep IPAddress

    2. Update DB_* to match your .env credentials.

    3. Install dependencies:
       pip install pytest pytest-html psutil pytest-mock

    4. Run all tests:
       pytest tests/ -v -s --html=tests/evidence/MASTER_report.html --self-contained-html
"""

import os
import sys
import pytest
import threading
from unittest.mock import MagicMock

# ─────────────────────────────────────────────────────────────────
# Make the project root importable so all app.* imports resolve
# ─────────────────────────────────────────────────────────────────
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

# ─────────────────────────────────────────────────────────────────
# ENVIRONMENT — Edit these to match your lab setup
# ─────────────────────────────────────────────────────────────────
TARGET_IP   = "192.168.150.130"   # VM IP — has ports 22 and 80 open
INTERNAL_IP = "192.168.1.1"  # Valid RFC-1918 — must pass Safety Interlock
EXTERNAL_IP = "8.8.8.8"      # External IP   — must always be blocked

DB_HOST = os.getenv("DB_HOST", "localhost")
DB_NAME = os.getenv("DB_NAME", "security_app")
DB_USER = os.getenv("DB_USER", "postgres")
DB_PASS = os.getenv("DB_PASS", "")


# ─────────────────────────────────────────────────────────────────
# FIXTURES
# ─────────────────────────────────────────────────────────────────

@pytest.fixture(scope="session")
def target_ip():
    """IP of the isolated Docker scan target (ports 22 and 80 open)."""
    return TARGET_IP

@pytest.fixture(scope="session")
def internal_ip():
    """A valid RFC-1918 address the Safety Interlock should allow."""
    return INTERNAL_IP

@pytest.fixture(scope="session")
def external_ip():
    """An external IP the Safety Interlock must always block."""
    return EXTERNAL_IP

@pytest.fixture(scope="session")
def flask_app():
    """Real Flask app instance for integration tests."""
    from app import create_app
    app = create_app()
    app.config["TESTING"] = True
    app.config["WTF_CSRF_ENABLED"] = False
    return app

@pytest.fixture(scope="session")
def app_context(flask_app):
    """Push a long-lived app context for the whole session."""
    with flask_app.app_context():
        yield

@pytest.fixture()
def db_conn(app_context):
    """
    Live psycopg2 connection inside an app context.
    Rolls back after every test to keep the DB clean.
    """
    import psycopg2
    from psycopg2.extras import RealDictCursor
    conn = psycopg2.connect(
        host=DB_HOST, dbname=DB_NAME, user=DB_USER, password=DB_PASS,
        cursor_factory=RealDictCursor
    )
    conn.autocommit = False
    yield conn
    conn.rollback()
    conn.close()

@pytest.fixture()
def mock_db_conn():
    """Lightweight mock psycopg2 connection — no real DB needed."""
    mock_conn   = MagicMock()
    mock_cursor = MagicMock()
    mock_conn.cursor.return_value  = mock_cursor
    mock_conn.__enter__ = MagicMock(return_value=mock_conn)
    mock_conn.__exit__  = MagicMock(return_value=False)
    return mock_conn, mock_cursor

@pytest.fixture()
def lock_pair():
    """Two fresh threading.Lock objects for deadlock tests."""
    return threading.Lock(), threading.Lock()

@pytest.fixture()
def fresh_scan_progress():
    """Clean SCAN_PROGRESS dict + PROGRESS_LOCK, mirroring scan.py module state."""
    return {}, threading.Lock()

@pytest.fixture()
def admin_user_id(db_conn):
    """Look up the real admin user_id from the database dynamically."""
    cursor = db_conn.cursor()
    cursor.execute("SELECT id FROM users WHERE role = 'admin' LIMIT 1")
    row = cursor.fetchone()
    assert row is not None, (
        "No admin user found in the database. "
        "Make sure the Flask app has been run at least once to create the default admin."
    )
    return row["id"]

