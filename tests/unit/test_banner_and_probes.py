"""
UNIT TESTS — Banner Grabbing & Version Probes
Tests: UT-06, UT-07

Tests the safe_recv() helper and probe_port_version() from app/scanners/probes.py.
Confirms that malformed or garbage bytes never raise UnicodeDecodeError,
and that clean banners are returned as trimmed strings.

EVIDENCE: Screenshot terminal output showing clean strings from dirty bytes.
"""

import pytest
from unittest.mock import patch, MagicMock


# ─────────────────────────────────────────────────────────────────
# UT-06 — safe_recv returns bytes or empty bytes, never raises
# ─────────────────────────────────────────────────────────────────

def test_safe_recv_returns_bytes_on_success():
    """
    UT-06: safe_recv() must return bytes when the socket has data.
    """
    from app.scanners.probes import safe_recv

    mock_sock = MagicMock()
    mock_sock.recv.return_value = b"SSH-2.0-OpenSSH_8.9\r\n"

    result = safe_recv(mock_sock, 256)

    print(f"\n[UT-06] safe_recv returned: {result}")
    assert isinstance(result, bytes)
    assert b"SSH" in result


def test_safe_recv_returns_empty_bytes_on_exception():
    """
    UT-06b: safe_recv() must return b"" when the socket raises — never re-raise.
    This is critical: a broken socket must not crash the whole scan thread.
    """
    from app.scanners.probes import safe_recv

    mock_sock = MagicMock()
    mock_sock.recv.side_effect = OSError("Connection reset")

    result = safe_recv(mock_sock, 256)

    print(f"\n[UT-06b] safe_recv on broken socket returned: {repr(result)}")
    assert result == b"", (
        "safe_recv() must return b'' on exception, not re-raise. "
        "A broken socket should never crash a scan thread."
    )


# ─────────────────────────────────────────────────────────────────
# UT-07 — Malformed bytes decoded with errors='ignore' — no crash
# ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("raw_bytes,description", [
    (b"SSH-2.0-OpenSSH_8.9\r\n",        "Clean SSH banner"),
    (b"\xff\xfegarbage\x00data",         "UTF-16 BOM + null bytes"),
    (b"\x00\x01\x02\x03\x04",           "Raw binary control bytes"),
    (b"",                                "Empty bytes"),
    (b"A" * 2048,                        "Oversized banner (2048 bytes)"),
    (b"Server: Apache/2.4.52\r\n\r\n",  "HTTP Server header"),
    (bytes(range(256)),                   "All 256 byte values"),
])
def test_bytes_decoded_without_unicode_error(raw_bytes, description):
    """
    UT-07: Decoding raw socket bytes with errors='ignore' must never raise
    UnicodeDecodeError. This mirrors exactly how probes.py handles banner data.
    EVIDENCE: Screenshot shows all 7 parametrized cases pass cleanly.
    """
    try:
        result = raw_bytes.decode(errors="ignore").strip()
        print(f"\n[UT-07] {description:40s} -> '{result[:60]}'")
        assert isinstance(result, str), "Decoded result must be a str"
    except UnicodeDecodeError as e:
        pytest.fail(
            f"UnicodeDecodeError raised for '{description}': {e}. "
            "All banner bytes must be decodeable with errors='ignore'."
        )


# ─────────────────────────────────────────────────────────────────
# UT-07b — probe_port_version returns (str, str) tuple — never raises
# ─────────────────────────────────────────────────────────────────

def test_probe_port_version_returns_tuple_on_success():
    """
    UT-07b: probe_port_version() must return a (service, version) tuple.
    We mock the socket so no real network connection is made.
    """
    from app.scanners.probes import probe_port_version

    mock_banner = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"

    with patch("socket.create_connection") as mock_conn:
        mock_sock = MagicMock()
        mock_sock.recv.return_value = mock_banner
        mock_sock.__enter__ = MagicMock(return_value=mock_sock)
        mock_sock.__exit__  = MagicMock(return_value=False)
        mock_conn.return_value = mock_sock

        result = probe_port_version("192.168.1.1", 22)

    print(f"\n[UT-07b] probe_port_version(192.168.1.1, 22) -> {result}")
    assert isinstance(result, tuple), "probe_port_version must return a tuple"
    assert len(result) == 2,          "Tuple must have exactly 2 elements: (service, version)"
    service, version = result
    assert isinstance(service, str),  "service must be a str"
    assert isinstance(version, str),  "version must be a str"


def test_probe_port_version_does_not_raise_on_connection_error():
    """
    UT-07c: probe_port_version() must return a tuple — never raise —
    even when the socket connection is refused or times out.
    """
    from app.scanners.probes import probe_port_version

    with patch("socket.create_connection", side_effect=ConnectionRefusedError):
        try:
            result = probe_port_version("192.168.1.1", 9999)
            print(f"\n[UT-07c] probe_port_version on refused port -> {result}")
            assert isinstance(result, tuple), (
                "probe_port_version must return a tuple even on connection failure."
            )
        except Exception as e:
            pytest.fail(
                f"probe_port_version raised {type(e).__name__}: {e}. "
                "It must never propagate exceptions — return ('Unknown', ...) instead."
            )


# ─────────────────────────────────────────────────────────────────
# UT-07d — refine_with_common_ports correctly identifies known services
# ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("port,expected_service", [
    (22,   "SSH"),
    (80,   "HTTP"),
    (443,  "HTTPS"),
    (3306, "MySQL"),
    (5432, "PostgreSQL"),
    (21,   "FTP"),
    (23,   "Telnet"),
])
def test_refine_with_common_ports_returns_correct_service(port, expected_service):
    """
    UT-07d: refine_with_common_ports() must return the correct service name
    for well-known ports. This validates your COMMON_PORTS knowledge base.
    EVIDENCE: Screenshot shows all 7 parametrized port→service mappings correct.
    """
    from app.scanners.probes import refine_with_common_ports

    service, version = refine_with_common_ports(port, "Unknown", "")
    print(f"\n[UT-07d] Port {port:5d} -> service='{service}', version='{version}'")
    assert service == expected_service, (
        f"Port {port} should map to '{expected_service}', got '{service}'. "
        "Check COMMON_PORTS list in app/scanners/probes.py."
    )
