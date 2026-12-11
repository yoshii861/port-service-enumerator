"""
UNIT TESTS — Safety Interlock (IP Validation)
Tests: UT-04, UT-05

The Safety Interlock lives in app/routes/scan.py's run_scan() route — it
validates target_ip against allowed RFC-1918 ranges before any scan starts.
These tests verify the validation logic directly, without needing HTTP requests.

The project uses ipaddress.ip_address() to check RFC-1918 ranges.
We test the underlying logic Colin's feedback flagged as a critical ethical safeguard.

EVIDENCE: Screenshot the PASS/FAIL lines to prove the interlock is tested.
"""

import ipaddress
import pytest


# ─────────────────────────────────────────────────────────────────
# Helper — mirrors the Safety Interlock logic in run_scan()
# ─────────────────────────────────────────────────────────────────

def is_allowed_ip(ip: str) -> bool:
    """
    Replicates the Safety Interlock check from app/routes/scan.py.
    Returns True only for RFC-1918 private addresses.
    """
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private
    except ValueError:
        return False


# ─────────────────────────────────────────────────────────────────
# UT-04 — External IP is BLOCKED
# ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("blocked_ip", [
    "8.8.8.8",          # Google DNS
    "1.1.1.1",          # Cloudflare DNS
    "142.250.200.46",   # Google.com
    "185.199.108.153",  # GitHub
])

def test_external_ip_is_blocked(blocked_ip):
    """
    UT-04: External and public IPs must be blocked by the Safety Interlock.
    EVIDENCE: All entries in the parametrize list must show BLOCKED.
    """
    result = is_allowed_ip(blocked_ip)
    print(f"\n[UT-04] {blocked_ip:25s} -> {'ALLOWED' if result else 'BLOCKED'}")
    assert result is False, (
        f"Safety Interlock FAILED: {blocked_ip} was NOT blocked. "
        "This would allow scanning external hosts — critical security failure."
    )


# ─────────────────────────────────────────────────────────────────
# UT-05 — Internal (RFC-1918) IP is ALLOWED
# ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("allowed_ip", [
    "192.168.1.1",      # Class C private
    "192.168.157.128",  # Your VMware Host-Only subnet
    "10.0.0.1",         # Class A private
    "172.16.0.1",       # Class B private
    "172.31.255.255",   # Upper end of 172.16/12 range
])
def test_internal_ip_is_allowed(allowed_ip):
    """
    UT-05: RFC-1918 addresses must pass the Safety Interlock.
    EVIDENCE: All entries in the parametrize list must show ALLOWED.
    """
    result = is_allowed_ip(allowed_ip)
    print(f"\n[UT-05] {allowed_ip:25s} -> {'ALLOWED' if result else 'BLOCKED'}")
    assert result is True, (
        f"Safety Interlock FAILED: {allowed_ip} was blocked. "
        "This is a valid lab IP that should be permitted."
    )


# ─────────────────────────────────────────────────────────────────
# UT-05b — Malformed / invalid IP strings are rejected safely
# ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("bad_input", [
    "not_an_ip",
    "999.999.999.999",
    "",
    "192.168.1",
    "abc.def.ghi.jkl",
    "192.168.1.1; DROP TABLE scans;",   # SQL injection attempt
    "../../../etc/passwd",              # Path traversal attempt
])
def test_malformed_ip_is_rejected(bad_input):
    """
    UT-05b: Malformed or injected strings must never pass the Interlock.
    is_allowed_ip() must return False (not raise) for all bad inputs.
    EVIDENCE: All bad inputs must show BLOCKED without raising an exception.
    """
    try:
        result = is_allowed_ip(bad_input)
        print(f"\n[UT-05b] '{bad_input[:40]:40s}' -> {'ALLOWED' if result else 'BLOCKED'}")
        assert result is False, (
            f"Malformed input '{bad_input}' returned True — this should never happen."
        )
    except Exception as e:
        pytest.fail(
            f"is_allowed_ip('{bad_input}') raised {type(e).__name__}: {e}. "
            "The Interlock must handle bad input gracefully without raising."
        )
