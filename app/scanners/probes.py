import os
import socket
import ssl
import re
import http.client
import struct
import urllib.parse
import base64
import logging
import sys

# --------------------------------------------------------------------
# DEBUG LOGGER SETUP
# --------------------------------------------------------------------
probe_logger = logging.getLogger("probe_debug")
probe_logger.setLevel(logging.DEBUG)
if not probe_logger.handlers:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter('[DEBUG-PROBE] %(message)s'))
    probe_logger.addHandler(handler)

# --------------------------------------------------------------------
# Default Timeout
DEFAULT_TIMEOUT = 2.0
# --------------------------------------------------------------------
# PRTG Credentials
# --------------------------------------------------------------------
# Optional. Only set these when scanning a PRTG server you own: they are sent to
# any host that identifies itself as PRTG (see README "Configuration reference").
PRTG_USERNAME = os.getenv("PRTG_USERNAME", "")
PRTG_PASSWORD = os.getenv("PRTG_PASSWORD", "")
PRTG_VERSION_CACHE = {}
# --------------------------------------------------------------------

RPC_UUID_MAP = {
    b"\x76\x33\x2c\x12": "Windows RPC (XP / 2003)",
    b"\x8a\x88\x5d\x04": "Windows RPC (Vista / 7 / 2008+)",
}


# --------------------------------------------------------------------

DATABASE_PORTS = {3306, 5432, 1521, 27017, 6379}

# --------------------------------------------------------------------
# COMMON_PORTS (Full list from helper.py)
# --------------------------------------------------------------------
COMMON_PORTS = [
    # FTP
    {
        "port": 21,
        "service": "FTP",
        "regexes": [
            r"(vsftpd|proftpd|pure-ftpd|FileZilla|Serv-U)[\s\/]?([\d.]+)",
            r"^220[ -](.+)$",
        ],
    },

    # SSH
    {
        "port": 22,
        "service": "SSH",
        "regexes": [
            r"(OpenSSH)[\s_]?([\d.p]+)",
            r"(Dropbear)[\s_]?([\d.]+)",
            r"^SSH-[0-9.]+-(.+)$",
        ],
    },

    # SMTP
    {
        "port": 25,
        "service": "SMTP",
        "regexes": [
            r"(Postfix|Exim|Sendmail|Microsoft ESMTP)[\s\/]?([\d.]+)?",
            r"^220[ -](.+)$",
        ],
    },

    # DNS
    {"port": 53, "service": "DNS"},

    # HTTP
    {
        "port": 80,
        "service": "HTTP",
        "regexes": [
            r"Server:\s*(Apache)[\/\s]?([\d.]+)",
            r"Server:\s*(nginx)[\/\s]?([\d.]+)",
            r"Server:\s*(Microsoft-IIS)[\/\s]?([\d.]+)",
            r"Server:\s*(Caddy)[\/\s]?([\d.]+)",
            r"Server:\s*(lighttpd)[\/\s]?([\d.]+)",
            r"Server:\s*(PRTG)[\/\s]?([\d.+]+)?",       # PRTG
            r"(Server:\s*)([A-Za-z0-9\.\-\/]+)\s*",
        ],
    },

    # POP3 / IMAP
    {"port": 110, "service": "POP3"},
    {"port": 143, "service": "IMAP"},

    # HTTPS
    {
        "port": 443,
        "service": "HTTPS",
        "regexes": [
            r"Server:\s*(Apache)[\/\s]?([\d.]+)",
            r"Server:\s*(nginx)[\/\s]?([\d.]+)",
            r"Server:\s*(Microsoft-IIS)[\/\s]?([\d.]+)",
            r"Server:\s*(PRTG)[\/\s]?([\d.+]+)?",
            r"(Server:\s*)([A-Za-z0-9\.\-\/]+)\s*",
        ],
    },

    # MySQL
    {
        "port": 3306,
        "service": "MySQL",
        "regexes": [
            r"(mysqld)[\s\-]?([\d.]+)",
            r"mysql[^ \n]* ([0-9]+\.[0-9]+\.[0-9]+)",
        ],
    },

    # RDP
    {"port": 3389, "service": "RDP"},

    # Dev & HTTP-alt ports
    {"port": 5000, "service": "UPnP / Flask dev"},
    {
        "port": 5432,
        "service": "PostgreSQL",
        "regexes": [
            r"(PostgreSQL)[\s]?([\d.]+)",
        ],
    },

    {
        "port": 8000,
        "service": "HTTP-Alt",
        "regexes": [
            r"Server:\s*(Splunkd)[\/\s]?([\d.]+)?",  # Splunk
            r"Server:\s*(Apache)[\/\s]?([\d.]+)",
            r"Server:\s*(nginx)[\/\s]?([\d.]+)",
            r"(Server:\s*)([A-Za-z0-9\.\-\/]+)\s*",
        ],
    },
    {
        "port": 8080,
        "service": "HTTP-Alt",
        "regexes": [
            r"Server:\s*(iSpy)[\/\s]?([\d.]+)?",     # iSpy
            r"Server:\s*(Apache)[\/\s]?([\d.]+)",
            r"Server:\s*(nginx)[\/\s]?([\d.]+)",
            r"(Server:\s*)([A-Za-z0-9\.\-\/]+)\s*",
        ],
    },
    {
        "port": 8443,
        "service": "HTTP-Alt",
        "regexes": [
            r"Server:\s*(Apache)[\/\s]?([\d.]+)",
            r"Server:\s*(nginx)[\/\s]?([\d.]+)",
            r"(Server:\s*)([A-Za-z0-9\.\-\/]+)\s*",
        ],
    },

    # Extra HTTP-ish
    {
        "port": 81,
        "service": "HTTP-Alt",
        "regexes": [
            r"Server:\s*(Apache)[\/\s]?([\d.]+)",
            r"Server:\s*(nginx)[\/\s]?([\d.]+)",
            r"(Server:\s*)([A-Za-z0-9\.\-\/]+)",
        ],
    },
    {"port": 591, "service": "FileMaker Web"},
    {
        "port": 8008,
        "service": "HTTP-Alt",
        "regexes": [
            r"Server:\s*(Apache)[\/\s]?([\d.]+)",
            r"Server:\s*(nginx)[\/\s]?([\d.]+)",
            r"(Server:\s*)([A-Za-z0-9\.\-\/]+)",
        ],
    },
    {
        "port": 8888,
        "service": "HTTP-Alt",
        "regexes": [
            r"Server:\s*(Apache)[\/\s]?([\d.]+)",
            r"Server:\s*(nginx)[\/\s]?([\d.]+)",
            r"(Server:\s*)([A-Za-z0-9\.\-\/]+)",
        ],
    },

    # Databases
    {
        "port": 1521,
        "service": "Oracle SQL",
        "regexes": [
            r"(Oracle)[\s\-]?([\w.\-]+)",
        ],
    },
    {
        "port": 27017,
        "service": "MongoDB",
        "regexes": [
            r"(MongoDB)[\s\-]?([\d.]+)",
        ],
    },
    {
        "port": 6379,
        "service": "Redis",
        "regexes": [
            r"(redis)[\s\-]?([\d.]+)",
            r"\bredis\b",
        ],
    },

    # Email TLS variants
    {"port": 465, "service": "SMTPS"},
    {"port": 587, "service": "SMTP Submission"},
    {"port": 993, "service": "IMAPS"},
    {"port": 995, "service": "POP3S"},

    # Directory services
    {
        "port": 389,
        "service": "LDAP",
        "regexes": [
            r"(OpenLDAP|ActiveDirectory)[\s\/]?([\d.]+)",
        ],
    },
    {
        "port": 636,
        "service": "LDAPS",
        "regexes": [
            r"(OpenLDAP|ActiveDirectory)[\s\/]?([\d.]+)",
        ],
    },
    
    {
	    "port": 8089,
	    "service": "Splunkd",
	    "regexes": [r"Server:\s*(Splunkd)[\/\s]?([\d.]+)"]
	},
	
	{
	    "port": 10243,
	    "service": "Windows Media Player Sharing",
	    "regexes": [r"Server:\s*(Microsoft-HTTPAPI)[\/\s]?([\d.]+)"]
	},


    # VPN / sec
    {"port": 1194, "service": "OpenVPN"},
    {"port": 500, "service": "ISAKMP / IPSec"},
    {"port": 4500, "service": "IPSec NAT-T"},

    # SMB / Windows
    {"port": 135, "service": "RPC"},
    {"port": 137, "service": "NetBIOS"},
    {"port": 138, "service": "NetBIOS Datagram"},
    {
        "port": 139,
        "service": "SMB",
        "regexes": [
            r"(Samba)[\s\/]?([\d.]+)",
            r"(Windows)[\s\-]?([\d.]+)",
            r"(SMB)[\s]?([0-9._]+)", # Added specific capture for "SMB 2.0.2" style strings
        ],
    },
    {
        "port": 445,
        "service": "SMB / Samba",
        "regexes": [
            r"(Samba)[\s\/]?([\d.]+)",
            r"(Windows)[\s\-]?([\d.]+)",
            r"(SMB)[\s]?([0-9._]+)", # Added specific capture
        ],
    },

    # Telnet
    {
        "port": 23,
        "service": "Telnet",
        "regexes": [
            r"(Telnet)[\s\/]?([\d.]+)",
            r"^Telnet[^\n]*$",
        ],
    },

    # NTP / Syslog / SNMP
    {"port": 123, "service": "NTP"},
    {"port": 514, "service": "Syslog"},
    {"port": 161, "service": "SNMP"},

    # IoT / cameras
    {
        "port": 554,
        "service": "RTSP",
        "regexes": [
            r"(RTSP)[\s\/]?([\d.]+)",
            r"(Live555)[\s\/]?([\d.]+)",
            r"Server:\s*(rtspd|rtspserver)[\/\s]?([\d.]+)",
        ],
    },
    {"port": 37777, "service": "Dahua DVR"},
    {"port": 50000, "service": "Ubiquiti Discovery"},

    # MQ / dev
    {
        "port": 5672,
        "service": "AMQP / RabbitMQ",
        "regexes": [
            r"(RabbitMQ)[\s\-]?([\d.]+)",
        ],
    },
    {
        "port": 1883,
        "service": "MQTT",
        "regexes": [
            r"(Mosquitto|MQTT)[\s\-]?([\d.]+)",
        ],
    },

    # Git
    {"port": 9418, "service": "Git Daemon"},

    # Docker / K8s
    {"port": 2375, "service": "Docker API (NO TLS!)"},
    {"port": 2376, "service": "Docker API (TLS)"},

    # Printing
    {
        "port": 631,
        "service": "IPP / CUPS",
        "regexes": [
            r"(CUPS)[\s\-]?([\d.]+)",
        ],
    },

    # VNC
    {
        "port": 5900,
        "service": "VNC",
        "regexes": [
            r"(RFB\s?)([\d.]+)",
        ],
    },

    # Game
    {
        "port": 25565,
        "service": "Minecraft",
        "regexes": [
            r"(MC|minecraft)[\s\-]?([\d.]+)",
        ],
    },

    # Extra SMB2/3
    {"port": 1445, "service": "SMB2"},
]


def get_common_entry(port: int):
    for entry in COMMON_PORTS:
        if entry["port"] == port:
            return entry
    return None

def refine_with_common_ports(port: int, service: str, version: str):
    entry = get_common_entry(port)
    if not entry:
        return service, version

    service_name = entry["service"]

    # Logic to keep existing version if it's "better" than generic
    if version and version != "No identifiable version":
        return service_name, version

    patterns = entry.get("regexes", [])
    if not version: version = ""

    for pattern in patterns:
        m = re.search(pattern, version, re.IGNORECASE | re.MULTILINE)
        if not m: continue
        if m.lastindex and m.lastindex >= 2:
            return service_name, f"{m.group(1).strip()} {m.group(2).strip()}"
        if m.lastindex and m.lastindex >= 1:
            return service_name, m.group(1).strip()

    return service_name, version

# --------------------------------------------------------------------
# SMB Logic (Impacket)
# --------------------------------------------------------------------
try:
    from impacket.smbconnection import SMBConnection
    HAS_IMPACKET = True
    probe_logger.info("Impacket library loaded successfully.")
except ImportError:
    HAS_IMPACKET = False
    probe_logger.warning("Impacket library NOT found. SMB detection will be limited.")

def smb_dialect_to_str(dialect):
    if dialect == 0x0202: return "SMB 2.0.2"
    elif dialect == 0x0210: return "SMB 2.1"
    elif dialect == 0x0300: return "SMB 3.0"
    elif dialect == 0x0302: return "SMB 3.0.2"
    elif dialect == 0x0311: return "SMB 3.1.1"
    if dialect in (0x0000, 0x0001, 0x0002, 0x0100, 0x02FF):
        return f"SMB1 (dialect {hex(dialect)})"
    return f"SMB (dialect {hex(dialect)})"

def smb_version_impacket(host, port, timeout):
    if not HAS_IMPACKET:
        probe_logger.debug(f"Skipping Impacket check for {host}:{port} (Library missing)")
        return None
    try:
        probe_logger.debug(f"Starting Impacket SMBConnection to {host}:{port}...")
        conn = SMBConnection(
            remoteName="*SMBSERVER",
            remoteHost=host,
            sess_port=port,
            timeout=timeout
        )
        dialect = conn.getDialect()
        conn.close()
        result = smb_dialect_to_str(dialect)
        probe_logger.info(f"Impacket success {host}:{port} -> {result}")
        return result
    except Exception as e:
        probe_logger.error(f"Impacket failed for {host}:{port}: {e}")
        return None

def probe_smb_manual(host, port, timeout):
    """Fallback Manual Probe with NetBIOS Session Request support"""
    probe_logger.debug(f"Starting Manual SMB Probe {host}:{port}")

    netbios_req = (
        b"\x81\x00\x00\x44" +
        b"\x20\x43\x4b\x46\x44\x45\x4e\x45\x43\x46\x44\x45\x46\x46\x43\x46\x47" +
        b"\x45\x46\x46\x43\x43\x41\x43\x41\x43\x41\x43\x41\x43\x41\x43\x41\x00" +
        b"\x20\x43\x41\x43\x41\x43\x41\x43\x41\x43\x41\x43\x41\x43\x41\x43\x41" +
        b"\x43\x41\x43\x41\x43\x41\x43\x41\x43\x41\x43\x41\x43\x41\x43\x41\x00"
    )
    smb2_neg = (
        b"\x00\x00\x00\x44" + b"\xfeSMB" + b"\x40\x00" + b"\x00\x00" +
        b"\x00\x00\x00\x00" + b"\x00\x00" + b"\x00\x00" + b"\x00\x00\x00\x00" +
        b"\x00\x00\x00\x00" + b"\x00\x00\x00\x00\x00\x00\x00\x00" +
        b"\xfe\xff\x00\x00" + b"\x00\x00\x00\x00" + b"\x00\x00\x00\x00\x00\x00\x00\x00" +
        b"\x00" * 16 + b"\x24\x00" + b"\x02\x00" + b"\x01\x00" + b"\x00\x00" +
        b"\x00\x00\x00\x00" + b"\x00" * 16 + b"\x00\x00\x00\x00" + b"\x00\x00" +
        b"\x00\x00" + b"\x02\x02\x10\x02"
    )

    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            if port == 139:
                s.sendall(netbios_req)
                resp = s.recv(4)
                probe_logger.debug(f"Manual NetBIOS Response: {resp.hex() if resp else 'None'}")
                if not resp or resp[0] != 0x82:
                    return None

            s.sendall(smb2_neg)
            data = s.recv(512)
            probe_logger.debug(f"Manual SMB Response Hex: {data[:20].hex()}...")

            if b"\xfeSMB" in data: return "SMB", "SMBv2+ Detected"
            elif b"\xffSMB" in data: return "SMB", "SMBv1 Detected"
    except Exception as e:
        probe_logger.debug(f"Manual SMB Probe Error: {e}")
        pass
    return None

# --------------------------------------------------------------------
# DNS CHAOS Logic
# --------------------------------------------------------------------
def build_version_bind_query():
    txid = 0x1234
    flags = 0x0100
    header = struct.pack("!HHHHHH", txid, flags, 1, 0, 0, 0)
    qname = b"\x07version\x04bind\x00"
    return header + qname + struct.pack("!HH", 16, 3) # TXT, CHAOS

def parse_version_bind_response(data: bytes):
    if len(data) < 12: return None
    txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
    if ancount == 0: return None
    offset = 12
    # skip question
    while offset < len(data) and data[offset] != 0: offset += 1
    offset += 1 + 4
    # parse answer
    if offset + 12 > len(data): return None
    _, _, _, rdlength = struct.unpack("!HHIH", data[offset+2:offset+12])
    rdata_offset = offset + 12
    if rdata_offset + rdlength > len(data): return None
    rdata = data[rdata_offset:rdata_offset+rdlength]
    if not rdata: return None
    txt_len = rdata[0]
    return rdata[1:1+txt_len].decode(errors="ignore")

def get_dns_version(host, port=53, timeout=2.0):
    query = build_version_bind_query()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(query, (host, port))
        data, _ = sock.recvfrom(512)
        return parse_version_bind_response(data)
    except:
        return None
    finally:
        sock.close()

def probe_dns_tcp(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            # Simple google.com query
            query = b"\x00\x1c" + b"\x01\x00" + b"\x00\x01" + b"\x00\x00" * 4 + b"\x06google\x03com\x00" + b"\x00\x01\x00\x01"
            sock.sendall(len(query).to_bytes(2, "big") + query)
            if safe_recv(sock, 512):
                return "DNS", "DNS Query Response"
    except: pass
    return None

# --------------------------------------------------------------------
# PRTG Logic
# --------------------------------------------------------------------
def _extract_prtg_version_from_text(data: str):
    m = re.search(r"<version>\s*([^<]+)\s*</version>", data, re.IGNORECASE)
    if m: return m.group(1).strip()
    m = re.search(r'"version"\s*:\s*"([^"]+)"', data, re.IGNORECASE)
    if m: return m.group(1).strip()
    return None

def get_prtg_version_via_api(host, timeout=3.0):
    if host in PRTG_VERSION_CACHE: return PRTG_VERSION_CACHE[host]
    if not PRTG_USERNAME or not PRTG_PASSWORD: return None

    user, pwd = PRTG_USERNAME, PRTG_PASSWORD
    params = "username=%s&password=%s" % (urllib.parse.quote(user), urllib.parse.quote(pwd))

    auth_header = "Basic " + base64.b64encode(f"{user}:{pwd}".encode()).decode()
    schemes_ports = [("https", 443), ("http", 80)]

    for scheme, port in schemes_ports:
        # Try params first
        try:
            if scheme == "https":
                ctx = ssl._create_unverified_context()
                conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=timeout)

            # Check 1: Param Auth
            conn.request("GET", f"/api/getstatus.xml?content=system&{params}")
            resp = conn.getresponse()
            data = resp.read().decode(errors="ignore")
            ver = _extract_prtg_version_from_text(data)
            if ver:
                res = f"PRTG Network Monitor {ver}"
                PRTG_VERSION_CACHE[host] = res; conn.close(); return res

            # Check 2: Basic Auth
            conn.request("GET", "/api/getstatus.xml?content=system", headers={"Authorization": auth_header})
            resp = conn.getresponse()
            data = resp.read().decode(errors="ignore")
            ver = _extract_prtg_version_from_text(data)
            if ver:
                res = f"PRTG Network Monitor {ver}"
                PRTG_VERSION_CACHE[host] = res; conn.close(); return res

            conn.close()
        except: pass

    PRTG_VERSION_CACHE[host] = None
    return None

# --------------------------------------------------------------------
# Standard Probes
# --------------------------------------------------------------------
def safe_recv(sock, num=1024):
    try: return sock.recv(num)
    except: return b""

def probe_rpc(host, port, timeout):
    """
    Proper MS-RPC Endpoint Mapper probe
    """
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            # Minimal DCE/RPC bind request
            bind_req = (
                b"\x05\x00\x0b\x03" +      # version + packet type
                b"\x10\x00\x00\x00" +      # flags
                b"\x48\x00\x00\x00" +      # frag length
                b"\x01\x00\x00\x00" +      # call id
                b"\x01\x00\x01\x00" +
                b"\x00\x00\x01\x00"
            )

            s.sendall(bind_req)
            resp = safe_recv(s, 128)

            for sig, name in RPC_UUID_MAP.items():
                if sig in resp:
                    return "RPC", name

            if resp:
                return "RPC", "Microsoft RPC Endpoint Mapper"

    except Exception:
        pass

    return None

def probe_rtsp(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            req = (
                f"OPTIONS rtsp://{host}/ RTSP/1.0\r\n"
                f"CSeq: 1\r\n"
                f"User-Agent: VLC/3.0\r\n\r\n"
            ).encode()

            sock.sendall(req)
            resp = safe_recv(sock, 512).decode(errors="ignore")

            if "RTSP" not in resp:
                return None

            m = re.search(r"Server:\s*(.+)", resp, re.IGNORECASE)
            if m:
                return "RTSP", m.group(1).strip()

            if "Live555" in resp:
                return "RTSP", "Live555 Streaming Media"

            return "RTSP", "RTSP Service Detected"

    except Exception:
        pass

    return None

def recv_exact(sock, length):
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            break
        data += chunk
    return data

def probe_http_fingerprint(host, port, timeout):
    try:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.request("GET", "/")
        r = conn.getresponse()
        srv, ver = r.getheader("Server"), f"HTTP {r.status} {r.reason}"
        conn.close()
        return "HTTP", (srv if srv else ver)
    except: pass
    return None

def probe_https_unsafe(host, port, timeout):
    try:
        ctx = ssl._create_unverified_context()
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
        conn.request("GET", "/")
        r = conn.getresponse()
        srv, ver = r.getheader("Server"), f"HTTPS {r.status} {r.reason}"
        conn.close()
        return "HTTPS", (srv if srv else ver)
    except: pass
    return None

def probe_mysql_version(host, port, timeout):
    """
    MySQL handshake probe (strict & safe).
    Only accepts protocol version 10 handshakes.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            # Read packet header (4 bytes)
            header = recv_exact(sock, 4)
            if not header or len(header) != 4:
                return None

            payload_len = header[0] | (header[1] << 8) | (header[2] << 16)

            payload = recv_exact(sock, payload_len)
            if not payload or len(payload) < 2:
                return None

            # 🚨 CRITICAL CHECK
            # MySQL handshake protocol version MUST be 0x0A
            protocol_version = payload[0]
            if protocol_version != 0x0A:
                # This is NOT a handshake (likely ERR packet 0xFF)
                return None

            # Extract server version string
            server_part = payload[1:]
            raw_version = server_part.split(b"\x00", 1)[0]
            version = raw_version.decode(errors="ignore")

            if re.match(r"\d+\.\d+(\.\d+)?", version):
                return "MySQL", version

    except Exception as e:
        probe_logger.debug(f"MySQL probe failed: {e}")

    return None

def probe_postgresql_version(host, port, timeout):
    """
    Robust PostgreSQL version detection using:
    1) SSLRequest fingerprinting
    2) Startup packet error leakage
    3) Protocol version mismatch trigger
    """
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:

            # -------------------------------------------------
            # Method 1: SSLRequest Trick
            # -------------------------------------------------
            try:
                # Send SSLRequest (Code 80877103)
                ssl_request = struct.pack("!II", 8, 80877103)
                sock.sendall(ssl_request)
                response = sock.recv(1)

                # If server supports SSL (returns 'S'), we perform a standard startup
                # If it doesn't (returns 'N' or error), we just continue to startup
                
                # Note: We don't actually perform the SSL handshake here because 
                # we want to read the plain text error message from the server
                # regarding the startup packet.
            except Exception:
                pass

            # -------------------------------------------------
            # Method 2: Startup Packet (Protocol 3.0)
            # -------------------------------------------------
            # user=invalid, database=invalid
            params = b"user\x00invalid\x00database\x00invalid\x00\x00"
            # Protocol 3.0 (0x00030000)
            length = 4 + 4 + len(params)
            packet = struct.pack("!I I", length, 196608) + params
            sock.sendall(packet)

            data = safe_recv(sock, 2048)
            decoded = data.decode(errors="ignore")
            
            # --- FIX: Check for specific version BEFORE generic error ---
            
            # Look for explicit "PostgreSQL X.X" strings
            m = re.search(r"PostgreSQL\s+([\d\.]+)", decoded, re.IGNORECASE)
            if m:
                return "PostgreSQL", m.group(1)
            
            # Look for Debian/Ubuntu specific banners often leaked in errors
            m = re.search(r"server version: ([\d\.]+)", decoded, re.IGNORECASE)
            if m:
                return "PostgreSQL", m.group(1)

            # Common error strings which fingerprint PostgreSQL
            if "FATAL" in decoded or "authentication failed" in decoded:
                # We know it is Postgres, but version is hidden
                return "PostgreSQL", "Detected (Version hidden by server)"

    except Exception as e:
        probe_logger.debug(f"PostgreSQL probe failed: {e}")

    return None




def probe_generic_banner(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            banner = safe_recv(sock, 256).decode(errors="ignore").strip()
            if banner: return "Unknown", banner
    except: pass
    return None

# --------------------------------------------------------------------
# MAIN PROBE ENTRY POINT (Integrated with helper.py Logic)
# --------------------------------------------------------------------
def probe_port_version(host, port, timeout=DEFAULT_TIMEOUT):
    probe_logger.info(f"--- Probe triggered for {host}:{port} ---")
    service = "Unknown"
    version = "No identifiable version"

    # --- 1. SPECIALIZED PROBES (Prioritized) ---

    # DNS
    if port == 53:
        txt = get_dns_version(host, port, timeout)
        if txt:
            service, version = "DNS", txt.replace("DNS server version: ", "")
        else:
            tcp_res = probe_dns_tcp(host, port, timeout)
            if tcp_res:
                service, version = tcp_res

    # MySQL
    elif port == 3306:
        mysql_res = probe_mysql_version(host, port, timeout)
        if mysql_res:
            service, version = mysql_res
                
        # PostgreSQL
    elif port == 5432:
        pg_res = probe_postgresql_version(host, port, timeout)
        if pg_res:
            service, version = pg_res


    # SMB
    elif port in (139, 445, 1445):
        probe_logger.debug(f"Executing SMB logic for {host}:{port}")
        smb_res = smb_version_impacket(host, port, timeout + 1.0)
        if smb_res:
            service = "SMB" if port == 139 else "SMB / Samba"
            version = smb_res
        else:
            manual_res = probe_smb_manual(host, port, timeout)
            if manual_res:
                service, version = manual_res

    # RPC
    elif port == 135:
        rpc_res = probe_rpc(host, port, timeout)
        if rpc_res:
            service, version = rpc_res

    # RTSP
    elif port == 554:
        rtsp_res = probe_rtsp(host, port, timeout)
        if rtsp_res:
            service, version = rtsp_res

    # HTTP
    elif port in (80, 591, 8000, 8008, 8080, 8089, 8888, 5357, 10243):
	    res = probe_http_fingerprint(host, port, timeout)
	    if not res:
	        res = probe_https_unsafe(host, port, timeout)
	    
	    if res:
	        service, version = res


    # HTTPS
    elif port in (443, 8443, 9443):
        res = probe_https_unsafe(host, port, timeout)
        if res:
            service, version = res

    # --- GENERIC FALLBACK ---
    if service == "Unknown" and port not in DATABASE_PORTS:
        gen_res = probe_generic_banner(host, port, timeout)
        if gen_res:
            service, version = gen_res

    # --- PRTG API ENRICHMENT ---
    if "PRTG" in str(version) or "PRTG" in str(service):
        api_ver = get_prtg_version_via_api(host, timeout)
        if api_ver:
            version = api_ver

    # --- FINAL REFINEMENT ---
    service, version = refine_with_common_ports(port, service, version)

    probe_logger.info(f"Result for {port}: {service} | {version}")
    return service, version