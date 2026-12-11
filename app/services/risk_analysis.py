from app.services.knowledge_base import get_port_details

def assess_risk(open_ports, services, confidence):
    risk = "Low"
    advice_list = []
    risk_explanation = ""
    port_explanations = []

    # -----------------------------
    # 1. Port Classification Tiers
    # -----------------------------

    critical_ports = [445, 3389, 23, 21, 5900, 2375]
    admin_ports = [22, 5432, 3306, 1433, 6379]
    web_ports = [80, 443, 8080]

    critical_count = 0
    admin_count = 0

    # -----------------------------
    # 2. Analyze Ports
    # -----------------------------

    for port in open_ports:
        details = get_port_details(port)

        port_explanations.append(
            f"Port {port} ({details['service']}): {details['justification']}"
        )

        if port in critical_ports:
            critical_count += 1
        elif port in admin_ports:
            admin_count += 1

    # -----------------------------
    # 3. Determine Risk Level
    # -----------------------------

    # LOW
    if confidence <= 50 or not open_ports:
        risk = "Low"
        risk_explanation = "No significant exposure or high-risk services detected."
        advice_list = [
            "No immediate remediation required.",
            "Continue routine monitoring and periodic security reviews."
        ]

    # MEDIUM
    elif 50 < confidence <= 80:
        risk = "Medium"
        risk_explanation = (
            "Moderate exposure detected. Some services may require configuration hardening."
        )
        advice_list = [
            "Review exposed services and ensure secure configuration.",
            "Verify authentication mechanisms, patch levels, and firewall rules."
        ]

    # HIGH (Differentiated Logic)
    elif 80 < confidence <= 100 and (
        critical_count >= 1 or
        admin_count >= 2 or
        len(open_ports) >= 5
    ):
        risk = "High"
        risk_explanation = (
            "High-confidence detection of administrative or potentially exploitable services."
        )
        advice_list = [
            "Immediately review exposed high-risk services and restrict external access.",
            "Implement network segmentation and enforce strict access controls."
        ]

    # CRITICAL
    if confidence >= 80 and (
        critical_count >= 2 or
        len(open_ports) >= 10
    ):
        risk = "Critical"
        risk_explanation = (
            "Severe exposure detected. Multiple critical services significantly increase the attack surface."
        )
        advice_list = [
            "URGENT: Immediate containment of exposed critical services is required.",
            "Isolate the host from public or untrusted networks until remediation is complete.",
            "Conduct a full security audit and comprehensive vulnerability assessment."
        ]

    # -----------------------------
    # 4. Return Structured Result
    # -----------------------------

    return {
        "risk": risk,
        "explanation": risk_explanation,          # summary only
        "port_explanations": port_explanations,  # per-port (if needed elsewhere)
        "advice": advice_list                    # structured list
    }
