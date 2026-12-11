import subprocess
import platform

def get_ttl(ip):
    """
    Attempt to infer TTL by pinging once.
    Returns None if ping fails (e.g., blocked by firewall).
    """
    # specific flags based on local OS running the scanner
    param = '-n' if platform.system().lower() == 'windows' else '-c'
    
    try:
        output = subprocess.check_output(
            ["ping", param, "1", ip],
            stderr=subprocess.DEVNULL,
            universal_newlines=True
        )

        for line in output.splitlines():
            if "ttl=" in line.lower():
                return int(line.lower().split("ttl=")[1].split()[0])
    except Exception:
        return None

    return None


def infer_os(ttl, services=None):
    """
    Infer the Operating System based on TTL and Service Banners.
    """
    result = {
        "name": "Unknown",
        "confidence": 0
    }

    # --- 1. TTL Based Inference ---
    # Windows default TTL is usually 128
    # Linux/Unix default TTL is usually 64
    if ttl is not None:
        if ttl <= 64:
            result["name"] = "Linux"
            result["confidence"] += 40
        elif ttl <= 128:
            result["name"] = "Windows"
            result["confidence"] += 40
    
    # --- 2. Service Based Inference (The Fallback) ---
    # Even if TTL is None, we check this.
    if services:
        # Flatten list and convert to string for easy keyword search
        # Filter out None/Unknown entries to avoid false positives
        valid_services = [s for s in services if s and s != "Unknown"]
        service_str = " ".join(valid_services).lower()

        # Linux Indicators
        if "ssh" in service_str or "postfix" in service_str or "nginx" in service_str:
            if result["name"] == "Unknown":
                result["name"] = "Linux"
                result["confidence"] += 30
            elif result["name"] == "Linux":
                result["confidence"] += 20  # Boost confidence if it matches TTL

        # Windows Indicators
        if "microsoft" in service_str or "msrpc" in service_str or "smb" in service_str or "rdp" in service_str:
            if result["name"] == "Unknown":
                result["name"] = "Windows"
                result["confidence"] += 30
            elif result["name"] == "Windows":
                result["confidence"] += 20

        # Specific Container Indicators
        if "docker" in service_str or "kubernetes" in service_str:
             result["name"] = "Linux (Container Host)"
             result["confidence"] += 40

    # Cap confidence at 100
    result["confidence"] = min(result["confidence"], 100)

    return result
