from flask import Blueprint, render_template, request, jsonify, session, redirect, current_app
from app.db.scans import create_scan, get_scans, get_scans_filtered, count_scans_filtered, clear_user_scans, get_scan_details
from app.services.common_ports import get_ports, calculate_confidence
from app.services.os_fingerprinting import get_ttl, infer_os
from app.services.risk_analysis import assess_risk
from app.services.knowledge_base import get_port_details
from app.db.audit import log_event
from app.db.database import get_db
from app import limiter
import ast

# Service/version enrichment
from app.scanners.probes import probe_port_version

import socket
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed
import uuid
import threading

scan_bp = Blueprint("scan", __name__)

MAX_WORKERS = 100
SOCKET_TIMEOUT = 0.6

# --------------------------
# PRIVATE IP VALIDATION
# --------------------------
# Class A, B, C private ranges (RFC1918) + loopback for local testing
PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
]


def is_private_ip(ip_str):
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip_obj in net for net in PRIVATE_NETWORKS)

# --------------------------
# SCAN PROGRESS STATE
# --------------------------
SCAN_PROGRESS = {}
PROGRESS_LOCK = threading.Lock()


# --------------------------
# SINGLE PORT WORKER
# --------------------------
def scan_single_port(target_ip, entry, scan_token):
    port = entry["port"]

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(SOCKET_TIMEOUT)
        result = sock.connect_ex((target_ip, port))
        sock.close()

        if result != 0:
            return None  # not open

        try:
            service, version = probe_port_version(target_ip, port)
        except Exception:
            service, version = None, None
        
        # 1. Get raw values
        raw_service = service if service else entry.get("service", "Unknown")
        raw_version = version if version else "No identifiable version"

        # 2. Sanitize: Replace commas with semicolons to prevent list misalignment
        safe_service = raw_service.replace(",", " ") 
        safe_version = raw_version.replace(",", "; ")

        return {
            "port": port,
            "service": service if service else entry.get("service", "Unknown"),
            "version": version if version else "No identifiable version",
            "headers": {}
        }

    finally:
        # ALWAYS update progress
        with PROGRESS_LOCK:
            if scan_token in SCAN_PROGRESS:
                SCAN_PROGRESS[scan_token]["completed"] += 1
                SCAN_PROGRESS[scan_token]["percent"] = int(
                    (SCAN_PROGRESS[scan_token]["completed"] /
                     SCAN_PROGRESS[scan_token]["total"]) * 100
                )

def _run_scan_task(app, user, target_ip, ports, scan_token):
    """The actual scanning logic to be run in a background thread."""
    with app.app_context():
        ports_data = []
        open_ports = []

        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            futures = [
                executor.submit(scan_single_port, target_ip, entry, scan_token)
                for entry in ports
            ]

            for future in as_completed(futures):
                # Check if scan was stopped before processing result
                with PROGRESS_LOCK:
                    if SCAN_PROGRESS.get(scan_token, {}).get("status") == "stopped":
                        break  # Exit loop if stopped
                result = future.result()
                if result:
                    ports_data.append(result)
                    open_ports.append(result["port"])

        # If scan was stopped, don't proceed to analysis/saving
        with PROGRESS_LOCK:
            if SCAN_PROGRESS.get(scan_token, {}).get("status") == "stopped":
                return

        detected_services = [p["service"] for p in ports_data]
        ttl = get_ttl(target_ip)
        os_result = infer_os(ttl, detected_services)
        confidence = calculate_confidence(
            ttl=ttl, open_ports=open_ports, services=detected_services
        )
        risk_data = assess_risk(open_ports, detected_services, confidence)

        scan_id = create_scan(
            user_id=user["id"],
            target_ip=target_ip,
            os_fingerprint=os_result["name"],
            confidence=confidence,
            ports_data=ports_data,
            risk=risk_data["risk"],
            explanation=risk_data["explanation"],
            advice=risk_data["advice"],
        )

        log_event(user["username"], "SCAN", target_ip)

        final_result = [
            {"port": p["port"], "service": p["service"], "version": p.get("version", "N/A")}
            for p in ports_data
        ]

        with PROGRESS_LOCK:
            if scan_token in SCAN_PROGRESS:
                SCAN_PROGRESS[scan_token]["status"] = "complete"
                SCAN_PROGRESS[scan_token]["result"] = final_result
                SCAN_PROGRESS[scan_token]["scan_id"] = scan_id

# --------------------------
# DASHBOARD
# --------------------------
@scan_bp.route("/")
def dashboard():
    if "user" not in session:
        return redirect("/login")
    return render_template("index.html", title="Dashboard – Open Port Scanner")


# --------------------------
# HISTORY
# --------------------------
def _page_range(page, total_pages):
    """Return page numbers to display, with -1 representing an ellipsis gap."""
    if total_pages <= 7:
        return list(range(1, total_pages + 1))
    pages = sorted(
        {1, total_pages} |
        set(range(max(1, page - 2), min(total_pages + 1, page + 3)))
    )
    result = []
    for i, p in enumerate(pages):
        if i > 0 and p > pages[i - 1] + 1:
            result.append(-1)
        result.append(p)
    return result


@scan_bp.route("/scan_history")
def history():
    if "user" not in session:
        return redirect("/login")

    search = request.args.get("q", "").strip()
    risk   = request.args.get("risk", "").strip()
    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1

    per_page = 25

    scans = get_scans_filtered(
        session["user"],
        search=search or None,
        risk=risk or None,
        page=page,
        per_page=per_page,
    )
    total = count_scans_filtered(
        session["user"],
        search=search or None,
        risk=risk or None,
    )
    total_pages = max(1, (total + per_page - 1) // per_page)

    return render_template(
        "scan_history.html",
        history=scans,
        title="Scan History – Open Port Scanner",
        page=page,
        per_page=per_page,
        total=total,
        total_pages=total_pages,
        page_range=_page_range(page, total_pages),
        search=search,
        risk_filter=risk,
    )


# --------------------------
# RUN SCAN
# --------------------------
@scan_bp.route("/run_scan", methods=["POST"])
@limiter.limit("5 per minute")
def run_scan():
    if "user" not in session:
        return redirect("/login")

    user = session["user"]
    target_ip = request.form["target_ip"]
    scan_type = request.form.get("scan_type", "quick")

    if not is_private_ip(target_ip):
        return jsonify({"error": "External IP addresses are prohibited."}), 400

    # --------------------------
    # Port selection
    # --------------------------
    single_ports = None
    range_ports = None

    if scan_type == "single":
        raw = request.form.get("single_ports", "")
        single_ports = [
            int(p.strip()) for p in raw.split(",") if p.strip().isdigit()
        ] or None

    elif scan_type == "custom_range":
        start = request.form.get("range_start", "")
        end = request.form.get("range_end", "")
        if start.isdigit() and end.isdigit():
            start, end = int(start), int(end)
            if 1 <= start <= end <= 65535:
                range_ports = (start, end)

    ports = get_ports(
        scan_type=scan_type,
        single_ports=single_ports,
        range_ports=range_ports
    )

    # --------------------------
    # Init progress
    # --------------------------
    scan_token = str(uuid.uuid4())
    with PROGRESS_LOCK:
        SCAN_PROGRESS[scan_token] = {
            "total": len(ports),
            "completed": 0,
            "percent": 0,
            "status": "running"
        }

    app = current_app._get_current_object()
    scan_thread = threading.Thread(
        target=_run_scan_task,
        args=(app, user, target_ip, ports, scan_token)
    )
    scan_thread.start()

    return jsonify({"scan_token": scan_token})


# --------------------------
# PROGRESS ENDPOINT
# --------------------------
@scan_bp.route("/scan_progress/<scan_token>")
def scan_progress(scan_token):
    with PROGRESS_LOCK:
        progress = SCAN_PROGRESS.get(scan_token)

    if not progress:
        return jsonify({"status": "unknown"}), 404

    return jsonify(progress)

# --------------------------
# STOP SCAN
# --------------------------
@scan_bp.route("/stop_scan/<scan_token>", methods=["POST"])
@limiter.limit("10 per minute")
def stop_scan(scan_token):
    if "user" not in session:
        return jsonify({"error": "unauthorized"}), 401
    with PROGRESS_LOCK:
        if scan_token in SCAN_PROGRESS:
            SCAN_PROGRESS[scan_token]["status"] = "stopped"
    log_event(session["user"]["username"], "STOP_SCAN", f"Stopped scan with token {scan_token[:8]}...")
    return jsonify({"status": "stopped"})


# --------------------------
# CLEAR SCANS
# --------------------------
@scan_bp.route("/clear_scans", methods=["POST"])
@limiter.limit("5 per minute")
def clear_scans():
    if "user" not in session:
        return jsonify({"error": "unauthorized"}), 401

    user_id = session["user"]["id"]

    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("DELETE FROM scans WHERE user_id = %s", (user_id,))
        # Reset the sequence to 1 only when the table is fully empty,
        # preventing ID conflicts with other users' remaining records.
        cur.execute("SELECT COUNT(*) AS remaining FROM scans")
        remaining = cur.fetchone()["remaining"]
        if remaining == 0:
            cur.execute("ALTER SEQUENCE scans_id_seq RESTART WITH 1")
        conn.commit()

    log_event(session["user"]["username"], "CLEAR_SCANS")

    return jsonify({
        "status": "ok",
        "message": "Scan history cleared"
    })

# --------------------------
# DELETE SCAN
# --------------------------
@scan_bp.route("/scan/<int:scan_id>/delete", methods=["POST"])
@limiter.limit("3 per minute")
def delete_scan(scan_id):
    
    if "user" not in session:
        return jsonify({"error": "unauthorized"}), 401
    
    user = session["user"]
    
    # --- OWNERSHIP ENFORCEMENT (IDOR fix) ---
    conn = get_db()
    with conn.cursor() as cur:
        if user["role"] == "admin":
            cur.execute("DELETE FROM scans WHERE id = %s RETURNING id", (scan_id,))
        else:
            cur.execute(
                "DELETE FROM scans WHERE id = %s AND user_id = %s RETURNING id",
                (scan_id, user["id"]),
            )
        deleted = cur.fetchone()
        conn.commit()

    if not deleted:
        return jsonify({"error": "not found"}), 404

    log_event(user["username"], "DELETE_SCAN", str(scan_id))
    return jsonify({"status": "ok"})

# --------------------------
# VIEW SCAN
# --------------------------
@scan_bp.route("/scan/<int:scan_id>")
def view_scan(scan_id):
    if "user" not in session:
        return redirect("/login")

    data = get_scan_details(scan_id)
    if not data or not data["scan"]:
        return "Scan not found", 404
    
    user = session["user"]
    if user["role"] != "admin" and data["scan"]["user_id"] != user["id"]:
        return "Scan Not Found", 403

    advice_list = []
    advice_string = data["scan"].get("advice")
    if advice_string:
        try:
            parsed = ast.literal_eval(advice_string)
            if isinstance(parsed, (list, set, tuple)):
                advice_list = list(parsed)
        except (ValueError, SyntaxError):
            advice_list = [advice_string]

    enriched_ports = []
    for p in data["ports"]:
        details = get_port_details(p["port"])
        p["explanation"] = details["justification"]
        enriched_ports.append(p)

    return render_template(
        "scan_report.html",
        scan=data["scan"],
        ports=enriched_ports,
        advice_list=advice_list,
        title="Scan Report – Open Port Scanner"
    )

@scan_bp.context_processor
def inject_knowledge_base():
    """Makes get_port_details available to all templates in this blueprint."""
    return dict(get_port_details=get_port_details)    
   

   