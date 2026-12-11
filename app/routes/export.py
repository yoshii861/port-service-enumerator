# app/routes/export.py

import ast

from flask import Blueprint, jsonify, Response, session, redirect, send_file

from app.db.scans import get_scans, get_scan_details
from app.services.export import scan_to_json, scan_to_csv
from app.services.pdf_export import generate_scan_pdf
from app.services.knowledge_base import get_port_details
from app.db.audit import log_event
from app import limiter

export_bp = Blueprint("export", __name__)


@export_bp.route("/export/json/<int:scan_id>")
@limiter.limit("10 per hour")
def export_json(scan_id):
    if "user" not in session:
        return redirect("/login")

    scans = get_scans(session["user"])
    scan = next((s for s in scans if s["id"] == scan_id), None)

    if not scan:
        return jsonify({"error": "Scan not found"}), 404

    log_event(session["user"]["username"], "EXPORT_JSON", f"Exported scan ID {scan_id} to JSON")

    return Response(
        scan_to_json(scan),
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment; filename=scan_{scan_id}.json"}
    )


@export_bp.route("/csv/<int:scan_id>")
@limiter.limit("10 per hour")
def export_csv(scan_id):
    if "user" not in session:
        return redirect("/login")

    scans = get_scans(session["user"])
    scan = next((s for s in scans if s["id"] == scan_id), None)

    if not scan:
        return jsonify({"error": "Scan not found"}), 404

    log_event(session["user"]["username"], "EXPORT_CSV", f"Exported scan ID {scan_id} to CSV")

    return Response(
        scan_to_csv(scan),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename=scan_{scan_id}.csv"}
    )


@export_bp.route("/export/pdf/<int:scan_id>")
@limiter.limit("10 per hour")
def export_pdf(scan_id):
    if "user" not in session:
        return redirect("/login")

    # Security: verify the scan belongs to this user before generating
    user_scans = get_scans(session["user"])
    if not any(s["id"] == scan_id for s in user_scans):
        return jsonify({"error": "Scan not found"}), 404

    # Fetch full scan data with ports and headers
    data = get_scan_details(scan_id)
    if not data or not data["scan"]:
        return jsonify({"error": "Scan not found"}), 404

    scan = data["scan"]

    # Parse advice list — stored in DB as a Python list literal string
    advice_list = []
    advice_string = scan.get("advice")
    if advice_string:
        try:
            parsed = ast.literal_eval(advice_string)
            if isinstance(parsed, (list, set, tuple)):
                advice_list = list(parsed)
        except (ValueError, SyntaxError):
            advice_list = [advice_string]

    # Enrich ports with knowledge-base explanations (mirrors the view_scan route)
    enriched_ports = []
    for p in data["ports"]:
        details = get_port_details(p["port"])
        p["explanation"] = details["justification"]
        enriched_ports.append(p)

    buffer = generate_scan_pdf(scan, enriched_ports, advice_list)

    log_event(
        session["user"]["username"],
        "EXPORT_PDF",
        f"Exported scan {scan_id} as PDF"
    )

    safe_ip = str(scan.get("target_ip", "unknown")).replace(".", "_")
    filename = f"scan_{scan_id}_{safe_ip}.pdf"

    return send_file(
        buffer,
        as_attachment=True,
        download_name=filename,
        mimetype="application/pdf",
    )
