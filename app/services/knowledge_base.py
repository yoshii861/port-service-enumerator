PORT_KNOWLEDGE = {
    # --- Legacy / Diagnostic Services ---
    7: {"service": "Echo", "justification": "Diagnostic echo service. Often disabled but useful for network testing."},
    9: {"service": "Discard", "justification": "Packet discard service. Used for network diagnostics."},
    13: {"service": "Daytime", "justification": "Legacy time service. Used for basic system time queries."},
    37: {"service": "Time", "justification": "Legacy time synchronization protocol."},
    79: {"service": "Finger", "justification": "User information lookup service. Major privacy and enumeration risk."},
    113: {"service": "Ident", "justification": "Identification protocol. Leaks user information in legacy systems."},
    119: {"service": "NNTP", "justification": "Network News Transfer Protocol. Rare but still found on legacy servers."},

    # --- Windows Services ---
    21: {"service": "FTP", "justification": "File Transfer Protocol. Good for testing clear-text credential warnings."},
    80: {"service": "HTTP", "justification": "Standard web traffic (IIS Default / Apache / Nginx)."},
    81: {"service": "HTTP-Alt", "justification": "Alternate HTTP port often used by embedded devices and admin panels."},
    88: {"service": "Kerberos", "justification": "Windows authentication service. Critical for domain environments."},
    106: {"service": "POP3PW", "justification": "Legacy password exchange service for POP3."},
    135: {"service": "RPC", "justification": "Remote Procedure Call. Critical Windows component (RPC Endpoint Mapper)."},
    139: {"service": "NetBIOS-SSN", "justification": "Legacy Windows networking."},
    144: {"service": "NetBIOS-SMB", "justification": "Legacy Windows file sharing service."},
    199: {"service": "SMUX", "justification": "SNMP Multiplexer. Used for network monitoring services."},
    445: {"service": "SMB", "justification": "Server Message Block. The standard for Windows File Sharing."},
    513: {"service": "Rlogin", "justification": "Legacy remote login service. Major security risk."},
    514: {"service": "Rsh", "justification": "Remote shell service. Highly insecure legacy protocol."},
    515: {"service": "LPD", "justification": "Line Printer Daemon. Network printing service."},
    3389: {"service": "RDP", "justification": "Remote Desktop. Standard administrative access for Windows."},
    5357: {"service": "WSDAPI", "justification": "Web Services for Devices (Network Discovery)."},
    5985: {"service": "WinRM", "justification": "Windows Remote Management (HTTP). Modern admin management."},

    # --- Mail Services ---
    25: {"service": "SMTP", "justification": "Simple Mail Transfer Protocol. Used for sending email."},
    26: {"service": "SMTP-Alt", "justification": "Alternate SMTP port. Used by some mail servers."},
    110: {"service": "POP3", "justification": "Post Office Protocol. Legacy email retrieval service."},
    143: {"service": "IMAP", "justification": "Internet Message Access Protocol. Secure email retrieval."},
    465: {"service": "SMTPS", "justification": "Secure SMTP over SSL."},
    587: {"service": "SMTP-Submission", "justification": "Secure mail submission port."},
    993: {"service": "IMAPS", "justification": "Secure IMAP over SSL."},
    995: {"service": "POP3S", "justification": "Secure POP3 over SSL."},
    1110: {"service": "POP3-Alt", "justification": "Alternate POP3 service port."},

    # --- Database & Dev ---
    1433: {"service": "MSSQL", "justification": "Microsoft SQL Server. Common database target."},
    3306: {"service": "MySQL", "justification": "Common open-source database (often found on Dev machines)."},
    5432: {"service": "PostgreSQL", "justification": "Advanced open-source database."},
    3986: {"service": "MapInfo", "justification": "Geographic information database service."},
    4899: {"service": "Radmin", "justification": "Remote admin tool. Often abused by attackers."},

    # --- Linux / Unix Services ---
    22: {"service": "SSH", "justification": "Secure Shell. The standard for Linux administration."},
    23: {"service": "Telnet", "justification": "Unencrypted remote command line. Critical 'Red Flag' for scanners."},
    111: {"service": "RPCBind", "justification": "Remote Procedure Call binding service."},
    179: {"service": "BGP", "justification": "Border Gateway Protocol. Core internet routing service."},
    389: {"service": "LDAP", "justification": "Directory services. Common in enterprise authentication systems."},
    427: {"service": "SLP", "justification": "Service Location Protocol. Used for network service discovery."},
    513: {"service": "Rlogin", "justification": "Legacy Linux remote login protocol."},
    514: {"service": "Syslog", "justification": "Centralized logging service."},
    646: {"service": "LDP", "justification": "Label Distribution Protocol used in MPLS networks."},
    873: {"service": "RSYNC", "justification": "Remote file synchronization service. Valuable for data exfiltration testing."},
    2049: {"service": "NFS", "justification": "Network File System. Common Linux file sharing protocol."},

    # --- Web / Media / Streaming ---
    443: {"service": "HTTPS", "justification": "Secure web traffic."},
    444: {"service": "SNPP", "justification": "Paging protocol service. Rare legacy system."},
    544: {"service": "Kerberos-Admin", "justification": "Kerberos administrative service."},
    548: {"service": "AFP", "justification": "Apple Filing Protocol. macOS file sharing."},
    554: {"service": "RTSP", "justification": "Real Time Streaming Protocol."},
    631: {"service": "IPP", "justification": "Internet Printing Protocol."},
    1720: {"service": "H.323", "justification": "VoIP communication protocol."},
    1723: {"service": "PPTP", "justification": "Legacy VPN tunneling protocol."},
    1755: {"service": "MMS", "justification": "Microsoft Media Server streaming."},
    1900: {"service": "UPnP", "justification": "Universal Plug and Play. High IoT exposure risk."},

    # --- Application / Development ---
    2000: {"service": "Cisco SCCP", "justification": "Cisco IP phone call control protocol."},
    2001: {"service": "DC", "justification": "Legacy device control service."},
    2121: {"service": "FTP-Alt", "justification": "Alternate FTP port used by some servers."},
    2717: {"service": "MSMQ", "justification": "Microsoft Message Queuing service."},
    3000: {"service": "Dev-HTTP", "justification": "Common development web server port."},
    3128: {"service": "Squid-Proxy", "justification": "Common web proxy port."},
    5000: {"service": "Flask-Dev", "justification": "Typical Python Flask development server."},
    5009: {"service": "WinFS", "justification": "Windows file services API."},
    5051: {"service": "Cisco MGCP", "justification": "Media Gateway Control Protocol."},
    5060: {"service": "SIP", "justification": "Session Initiation Protocol for VoIP services."},
    5101: {"service": "Cisco XMPP", "justification": "Cisco messaging service."},
    5190: {"service": "AIM", "justification": "Legacy AOL Instant Messenger service."},

    # --- High Risk Remote Admin ---
    5631: {"service": "PCAnywhere", "justification": "Remote administration tool. High exploitation risk."},
    5666: {"service": "Nagios", "justification": "Monitoring service. Valuable attack target."},
    5800: {"service": "VNC-Web", "justification": "Web-based VNC remote desktop."},
    5900: {"service": "VNC", "justification": "Remote desktop protocol. High brute-force risk."},
    6000: {"service": "X11", "justification": "Linux graphical display service."},
    6001: {"service": "X11-Alt", "justification": "Alternate X11 display service."},
    6646: {"service": "McAfee ePO", "justification": "Enterprise security management platform."},
    7070: {"service": "RealMedia", "justification": "Streaming media service."},

    # --- Web Alternate & Admin Panels ---
    8000: {"service": "HTTP-Alt", "justification": "Alternate web service. Admin consoles often exposed here."},
    8008: {"service": "HTTP-Alt", "justification": "Alternate web service used by embedded devices."},
    8009: {"service": "AJP13", "justification": "Apache JServ Protocol. Internal web proxy protocol."},
    8080: {"service": "HTTP-Alt", "justification": "Alternate web port. Often used for development servers."},
    8081: {"service": "HTTP-Alt", "justification": "Secondary admin web interface."},
    8443: {"service": "HTTPS-Alt", "justification": "Secure alternate admin panel port."},
    8888: {"service": "HTTP-Alt", "justification": "Alternate development server port."},

    # --- Printers & Industrial ---
    9100: {"service": "JetDirect", "justification": "HP printer management interface."},

    # --- Admin & Control Panels ---
    9999: {"service": "Admin-Panel", "justification": "Common custom admin service port."},
    10000: {"service": "Webmin", "justification": "Linux system administration panel."},

    # --- Dynamic / Ephemeral ---
    32768: {"service": "RPC-Dynamic", "justification": "Dynamic RPC service range."},
    49152: {"service": "Dynamic", "justification": "Windows ephemeral port range."},
    49153: {"service": "Dynamic", "justification": "Windows ephemeral port range."},
    49154: {"service": "Dynamic", "justification": "Windows ephemeral port range."},
    49155: {"service": "Dynamic", "justification": "Windows ephemeral port range."},
    49156: {"service": "Dynamic", "justification": "Windows ephemeral port range."},
    49157: {"service": "Dynamic", "justification": "Windows ephemeral port range."},
}

def get_port_details(port):
    """Returns the Service and Educational Justification for a port."""
    return PORT_KNOWLEDGE.get(port, {
        "service": "Unknown",
        "justification": "Standard port use not listed in educational database. Further enumeration required."
    })
