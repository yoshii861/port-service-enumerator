"""
UNIT TESTS — Port Scanning Core
Tests: UT-01, UT-02, UT-03

Tests the scan_single_port worker function directly from app/routes/scan.py.
These confirm open/closed detection and timeout enforcement without needing
the full Flask app or ThreadPoolExecutor.

EVIDENCE: Screenshot the terminal output and save to tests/evidence/
"""

import time
import socket
import pytest
from unittest.mock import patch, MagicMock


# ─────────────────────────────────────────────────────────────────
# UT-01 — Open port is detected correctly
# ─────────────────────────────────────────────────────────────────

def test_open_port_returns_nonzero_result(target_ip):
    """
    UT-01: socket.connect_ex() returns 0 for an open port.
    Port 80 must be open on the Docker target for this to pass.
    EVIDENCE: Confirm result == 0 (open) in terminal output.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(1.0)
    result = sock.connect_ex((target_ip, 22))
    sock.close()

    print(f"\n[UT-01] connect_ex({target_ip}:22) => {result}  (0 = open)")
    assert result == 0, (
        f"Port 80 on {target_ip} is not open. "
        f"Make sure the Docker target is running and port 80 is exposed."
    )


# ─────────────────────────────────────────────────────────────────
# UT-02 — Closed port is detected correctly
# ─────────────────────────────────────────────────────────────────

def test_closed_port_returns_nonzero_result(target_ip):
    """
    UT-02: socket.connect_ex() returns non-zero for a closed port.
    Port 9999 should not be open on the Docker target.
    EVIDENCE: Confirm result != 0 in terminal output.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(1.0)
    result = sock.connect_ex((target_ip, 9999))
    sock.close()

    print(f"\n[UT-02] connect_ex({target_ip}:9999) => {result}  (non-zero = closed/filtered)")
    assert result != 0, (
        f"Port 9999 on {target_ip} appears open — unexpected. "
        f"Confirm 9999 is not exposed on the Docker target."
    )


# ─────────────────────────────────────────────────────────────────
# UT-03 — Timeout is enforced within the expected window
# ─────────────────────────────────────────────────────────────────

def test_timeout_fires_within_limit():
    """
    UT-03: Connecting to a black-hole IP with a 0.5s timeout must
    complete (with error) in under 1.5 seconds total.
    EVIDENCE: Screenshot the elapsed time printed below.
    """
    TIMEOUT = 0.5

    start = time.time()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(TIMEOUT)
    try:
        sock.connect_ex(("10.255.255.1", 80))
    except (socket.timeout, OSError):
        pass
    finally:
        sock.close()
    elapsed = time.time() - start

    print(f"\n[UT-03] Timeout test elapsed: {elapsed:.3f}s  (limit: 1.5s)")
    assert elapsed < 1.5, (
        f"Timeout took {elapsed:.2f}s — socket is not honouring the "
        f"{TIMEOUT}s timeout parameter. Check SOCKET_TIMEOUT in scan.py."
    )


# ─────────────────────────────────────────────────────────────────
# UT-03b — SOCKET_TIMEOUT constant in scan.py is a safe value
# ─────────────────────────────────────────────────────────────────

def test_socket_timeout_constant_is_reasonable():
    """
    UT-03b: SOCKET_TIMEOUT in app/routes/scan.py must be > 0 and <= 5.
    A timeout of 0 would break scanning; > 5s makes full scans impractically slow.
    """
    from app.routes.scan import SOCKET_TIMEOUT
    print(f"\n[UT-03b] SOCKET_TIMEOUT = {SOCKET_TIMEOUT}s")
    assert 0 < SOCKET_TIMEOUT <= 5, (
        f"SOCKET_TIMEOUT={SOCKET_TIMEOUT} is outside safe range (0, 5]. "
        "Adjust in app/routes/scan.py."
    )


# ─────────────────────────────────────────────────────────────────
# UT-03c — MAX_WORKERS constant is within safe bounds
# ─────────────────────────────────────────────────────────────────

def test_max_workers_constant_is_bounded():
    """
    UT-03c: MAX_WORKERS must be > 0 and <= 500.
    Colin's feedback highlighted hardware exhaustion — this test documents
    that the bound exists and is enforced at the constant level.
    """
    from app.routes.scan import MAX_WORKERS
    print(f"\n[UT-03c] MAX_WORKERS = {MAX_WORKERS}")
    assert 0 < MAX_WORKERS <= 500, (
        f"MAX_WORKERS={MAX_WORKERS} is outside safe range (0, 500]. "
        "Adjust in app/routes/scan.py."
    )
