from app.scanners.probes import probe_port_version


def identify_service(ip, port):

    try:
        service, version = probe_port_version(ip, port)

        return {
            "port": port,
            "service": safe_service,
            "version": safe_version,
            "headers": {}
        }


    except Exception:
        return "Unknown", None, None, {}