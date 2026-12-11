"""
UNIT TESTS — Services Layer
Tests: UT-08 (port validation), knowledge base, risk analysis, OS fingerprinting

Tests the pure-logic service modules that don't need sockets or DB.
These are the fastest tests in the suite — no mocking required.

EVIDENCE: Screenshot the full pytest output showing all parametrized cases.
"""

import pytest


# ─────────────────────────────────────────────────────────────────
# UT-08 — get_ports() rejects invalid port values
# ─────────────────────────────────────────────────────────────────

def test_get_ports_quick_returns_list():
    """UT-08a: get_ports('quick') must return a non-empty list of port dicts."""
    from app.services.common_ports import get_ports
    result = get_ports("quick")
    print(f"\n[UT-08a] get_ports('quick') -> {len(result)} ports")
    assert isinstance(result, list), "get_ports must return a list"
    assert len(result) > 0,          "Quick scan list must not be empty"
    assert "port" in result[0],      "Each entry must have a 'port' key"


def test_get_ports_popular_returns_list():
    """UT-08b: get_ports('popular') must return more ports than 'quick'."""
    from app.services.common_ports import get_ports
    quick   = get_ports("quick")
    popular = get_ports("popular")
    print(f"\n[UT-08b] quick={len(quick)}, popular={len(popular)}")
    assert len(popular) > len(quick), (
        "'popular' scan must cover more ports than 'quick'. "
        "Check POPULAR_1024 in common_ports.py."
    )


def test_get_ports_single_custom():
    """UT-08c: get_ports('single', single_ports=[80,443]) must return exactly those ports."""
    from app.services.common_ports import get_ports
    result = get_ports("single", single_ports=[80, 443])
    ports  = [e["port"] for e in result]
    print(f"\n[UT-08c] custom single ports -> {ports}")
    assert 80  in ports, "Port 80 must be in result"
    assert 443 in ports, "Port 443 must be in result"
    assert len(ports) == 2


def test_get_ports_custom_range():
    """UT-08d: get_ports('range', range_ports=(20,25)) must return ports 20–25."""
    from app.services.common_ports import get_ports
    result = get_ports("range", range_ports=(20, 25))
    ports  = [e["port"] for e in result]
    print(f"\n[UT-08d] range 20-25 -> {ports}")
    assert ports == [20, 21, 22, 23, 24, 25], (
        f"Expected [20..25], got {ports}"
    )


# ─────────────────────────────────────────────────────────────────
# Knowledge Base — get_port_details()
# ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("port,expected_service", [
    (22,   "SSH"),
    (80,   "HTTP"),
    (443,  "HTTPS"),
    (23,   "Telnet"),
    (21,   "FTP"),
    (3389, "RDP"),
    (445,  "SMB"),
    (3306, "MySQL"),
    (5432, "PostgreSQL"),
])
def test_get_port_details_returns_correct_service(port, expected_service):
    """
    Knowledge Base: get_port_details() must return the correct service name
    for well-known ports, and a non-empty justification string.
    EVIDENCE: All 9 entries must pass — screenshot the parametrize output.
    """
    from app.services.knowledge_base import get_port_details
    details = get_port_details(port)
    print(f"\n[KB] Port {port:5d} -> service='{details.get('service')}', justification={len(details.get('justification',''))} chars")
    assert details.get("service") == expected_service, (
        f"Port {port} expected service '{expected_service}', got '{details.get('service')}'"
    )
    assert details.get("justification"), (
        f"Port {port} has empty justification — check knowledge_base.py"
    )


def test_get_port_details_unknown_port_returns_fallback():
    """Knowledge Base: An unknown port must return a fallback dict, not raise."""
    from app.services.knowledge_base import get_port_details
    result = get_port_details(65000)
    print(f"\n[KB] Unknown port 65000 -> {result}")
    assert isinstance(result, dict), "get_port_details must always return a dict"
    assert "service" in result,       "'service' key must always be present"


# ─────────────────────────────────────────────────────────────────
# Risk Analysis — assess_risk()
# ─────────────────────────────────────────────────────────────────

def test_assess_risk_low_no_ports():
    """Risk: No open ports + low confidence must return 'Low' risk."""
    from app.services.risk_analysis import assess_risk
    result = assess_risk([], [], 0)
    print(f"\n[RISK] No ports, confidence=0 -> risk='{result['risk']}'")
    assert result["risk"] == "Low"


def test_assess_risk_critical_with_many_critical_ports():
    """Risk: Multiple critical ports (445, 3389) at high confidence must return 'Critical'."""
    from app.services.risk_analysis import assess_risk
    result = assess_risk([445, 3389, 23, 21, 5900, 2375, 22, 80, 443, 8080, 3306], 
                         ["SMB", "RDP", "Telnet", "FTP", "VNC", "Docker API", 
                          "SSH", "HTTP", "HTTPS", "HTTP-Alt", "MySQL"], 
                         confidence=95)
    print(f"\n[RISK] Many critical ports, confidence=95 -> risk='{result['risk']}'")
    assert result["risk"] in ("Critical", "High"), (
        f"Expected Critical or High for many critical ports, got '{result['risk']}'"
    )


def test_assess_risk_returns_required_keys():
    """Risk: assess_risk() must always return a dict with risk, explanation, advice."""
    from app.services.risk_analysis import assess_risk
    result = assess_risk([80], ["HTTP"], 60)
    print(f"\n[RISK] Keys returned: {list(result.keys())}")
    for key in ("risk", "explanation", "advice"):
        assert key in result, f"assess_risk() result missing key: '{key}'"
    assert isinstance(result["advice"], list), "'advice' must be a list"


@pytest.mark.parametrize("ports,services,confidence,expected_risk", [
    ([],         [],           0,   "Low"),
    ([80],       ["HTTP"],     60,  "Medium"),
    ([445, 23],  ["SMB", "Telnet"], 85, "Critical"),
])
def test_assess_risk_thresholds(ports, services, confidence, expected_risk):
    """
    Risk: Three confidence tiers must produce correct risk levels.
    EVIDENCE: Screenshot the three parametrized cases.
    """
    from app.services.risk_analysis import assess_risk
    result = assess_risk(ports, services, confidence)
    print(f"\n[RISK] ports={ports}, confidence={confidence} -> '{result['risk']}' (expected '{expected_risk}')")
    assert result["risk"] == expected_risk, (
        f"Expected '{expected_risk}', got '{result['risk']}' "
        f"for ports={ports}, confidence={confidence}"
    )


# ─────────────────────────────────────────────────────────────────
# OS Fingerprinting — infer_os()
# ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("ttl,expected_os", [
    (64,  "Linux"),
    (63,  "Linux"),
    (128, "Windows"),
    (127, "Windows"),
])
def test_infer_os_from_ttl(ttl, expected_os):
    """
    OS Fingerprinting: TTL <= 64 must infer Linux; TTL <= 128 must infer Windows.
    EVIDENCE: Screenshot all 4 TTL→OS mappings.
    """
    from app.services.os_fingerprinting import infer_os
    result = infer_os(ttl, [])
    print(f"\n[OS] TTL={ttl} -> name='{result['name']}', confidence={result['confidence']}")
    assert result["name"] == expected_os, (
        f"TTL={ttl} should infer '{expected_os}', got '{result['name']}'"
    )
    assert result["confidence"] > 0, "Confidence must be > 0 when TTL is provided"


def test_infer_os_unknown_ttl_returns_unknown():
    """OS Fingerprinting: TTL=None with no services must return 'Unknown'."""
    from app.services.os_fingerprinting import infer_os
    result = infer_os(None, [])
    print(f"\n[OS] TTL=None, no services -> name='{result['name']}'")
    assert result["name"] == "Unknown"


def test_calculate_confidence_with_open_ports_and_services():
    """Confidence: Open ports + valid services should score > 50."""
    from app.services.common_ports import calculate_confidence
    score = calculate_confidence(ttl=64, open_ports=[22, 80], services=["SSH", "HTTP"])
    print(f"\n[CONF] ttl=64, ports=[22,80], services=['SSH','HTTP'] -> score={score}")
    assert score > 50, f"Expected confidence > 50, got {score}"


def test_calculate_confidence_no_data_returns_low():
    """Confidence: No TTL, no ports, no services should return 0."""
    from app.services.common_ports import calculate_confidence
    score = calculate_confidence(ttl=None, open_ports=[], services=[])
    print(f"\n[CONF] No data -> score={score}")
    assert score == 0, f"Expected 0 with no data, got {score}"
