# app/routes/admin.py
from flask import Blueprint, render_template, session, redirect, request, flash, url_for, jsonify, current_app
import os

from app import limiter

from app.db.scans import (
    get_all_scans_with_usernames,
    get_user_scan_stats,
    get_risk_overview,
    delete_scan_by_id,
    get_scan_chart_data,
    get_user_scan_trend,
    get_profile_scan_stats
)

from app.db.users import (
    get_all_users,
    create_user,
    delete_user,
    update_user_role,
    admin_reset_password,
    admin_unlock_user,
    get_username_by_id
)
from app.db.database import get_db

from app.db.audit import (
    get_audit_summary,
    get_all_logs,
    log_event,
    clear_all_database_logs
)

admin_bp = Blueprint("admin", __name__)

# =========================================================
#  PAGE ROUTES
# =========================================================

@admin_bp.route("/admin_panel")
def admin_dashboard():
    if "user" not in session or session["user"]["role"] != "admin":
        return redirect("/")

    scans = get_all_scans_with_usernames()
    total_scans = len(scans)

    return render_template("admin_panel.html", scans=scans, total_scans=total_scans, title="Admin Panel – Open Port Scanner")

@admin_bp.route("/profile_overview")
def profile_dashboard():
    if "user" not in session:
        return redirect("/")
    return render_template("profile_overview.html", title="Profile – Open Port Scanner")

@admin_bp.route("/my_scan_stats")
def my_scan_stats():
    if "user" not in session:
        return redirect("/")
    stats = get_profile_scan_stats(session["user"]["id"])
    return render_template("my_scan_stats.html", stats=stats, title="My Scan Statistics – Open Port Scanner")

@admin_bp.route("/user_management")
def manage_users():
    if "user" not in session or session["user"]["role"] != "admin":
        return redirect("/")
    return render_template("user_management.html", title="User Management – Open Port Scanner")

@admin_bp.route("/audit_logs")
def audit_logs():
    if "user" not in session or session["user"]["role"] != "admin":
        return redirect("/")

    action_filter = request.args.get('filter')
    all_logs = get_all_logs()

    if action_filter == "SCANS":
        filtered_logs = [log for log in all_logs if log['action'] in ("SCAN", "CLEAR_SCANS", "DELETE_SCAN")]
    elif action_filter == "USERS":
        filtered_logs = [log for log in all_logs if log['action'] in ("ADD_USER", "DELETE_USER", "CHANGE_ROLE", "RESET_PASSWORD", "CHANGE_PASSWORD", "CHANGE_USERNAME", "ACCOUNT_LOCKED", "UNLOCK_USER")]
    elif action_filter == "SESSIONS":
        filtered_logs = [log for log in all_logs if log['action'] in ("LOGIN", "LOGOUT")]
    elif action_filter == "EXPORTS":
        filtered_logs = [log for log in all_logs if log['action'] in ("EXPORT_DATA", "EXPORT_JSON", "EXPORT_CSV")]
    else:
        filtered_logs = all_logs

    return render_template("audit_logs.html", logs=filtered_logs, get_color=get_log_color, current_filter=action_filter, title="Audit Logs – Open Port Scanner")

# =========================================================
#  TEMPLATE FILTERS
# =========================================================

def get_log_color(action):
    colors = {
        "DELETE_USER": "#ffdae0", # Light Pink
        "RESET_PASSWORD": "#ffdae0", # Light Pink 
        "DELETE_SCAN": "#ffdae0", # Light Pink
        "CLEAR_SCANS": "#ffdae0", # Light Pink
        "CLEAR_LOGS": "#ffdae0", # Light Pink
        "ACCOUNT_DELETED": "#fff9c4", # Light Yellow
        "EXPORT_DATA": "#e9c4ff", # Light Purple
        "EXPORT_JSON": "#e9c4ff", # Light Purple
        "EXPORT_CSV": "#e9c4ff", # Light Purple
        "ADD_USER": "#fff9c4", # Light Yellow
        "LOGOUT": "#fff9c4", # Light Yellow
        "CHANGE_ROLE": "#e3f2fd", # Light Blue
        "CHANGE_PASSWORD": "#e3f2fd", # Light Blue
        "CHANGE_USERNAME": "#e3f2fd", # Light Blue
        "LOGIN": "#e8f5e9", # Light Green
        "REGISTER": "#e8f5e9", # Light Green
        "SCAN": "#e8f5e9", # Light Green
        "ACCOUNT_LOCKED": "#ffdae0", # Light Pink
        "UNLOCK_USER": "#e3f2fd", # Light Blue
    }
    return colors.get(action, "#ffffff")

# -----------------------------
# Admin Dashboard (existing)
# -----------------------------
@admin_bp.route("/dashboard")
def dashboard():
    if "user" not in session or session["user"]["role"] != "admin":
        return redirect("/")

    scans = get_all_scans_with_usernames()
    total_scans = len(scans)

    return render_template(
        "admin_dashboard.html",
        scans=scans,
        total_scans=total_scans,
        title="Admin Dashboard – Open Port Scanner"
    )


@admin_bp.route("/analytics_dashboard")
def analytics():
    if "user" not in session or session["user"]["role"] not in ["CyberPro", "admin"]:
        return redirect("/")
    data = get_scan_chart_data()
    return render_template("analytics.html", title="Analytics – Open Port Scanner", **data)

@admin_bp.route("/scan_analytics")
def scan_analytics():
    if "user" not in session or session["user"]["role"] not in ["CyberPro", "admin"]:
        return redirect("/")
    data = get_scan_chart_data()
    return render_template("admin_charts.html", title="Scan Analytics – Open Port Scanner", **data)

@admin_bp.route("/admin/scan_user_list")
def api_scan_user_list():
    """List of users for the 'Scan Activity by User' search box on the analytics page."""
    if "user" not in session or session["user"]["role"] not in ["CyberPro", "admin"]:
        return jsonify({"error": "Unauthorized"}), 403
    return jsonify(get_all_users())

@admin_bp.route("/admin/user_scan_trend/<username>")
def api_user_scan_trend(username):
    """Daily scan counts for a specific user, for the analytics page trend chart."""
    if "user" not in session or session["user"]["role"] not in ["CyberPro", "admin"]:
        return jsonify({"error": "Unauthorized"}), 403

    all_users = get_all_users()
    target_user = next((u for u in all_users if u["username"] == username), None)
    if not target_user:
        return jsonify({"error": "User not found"}), 404

    return jsonify(get_user_scan_trend(target_user["id"]))

@admin_bp.route("/behaviour_insights")
def behaviour_insights():
    if "user" not in session or session["user"]["role"] not in ["CyberPro", "admin"]:
        return redirect("/")
    return render_template(
        "behaviour_insights.html",
        scan_stats=get_user_scan_stats(),
        audit_stats=get_audit_summary(),
        title="Behaviour Insights – Open Port Scanner"
    )

@admin_bp.route("/risk_overview")
def risk_overview():
    if "user" not in session or session["user"]["role"] not in ["CyberPro", "admin"]:
        return redirect("/")
    data = get_risk_overview()
    return render_template("admin_risk.html", data=data, title="Risk Overview – Open Port Scanner")

@admin_bp.route("/help")
def help_page():
    if "user" not in session:
        return redirect("/")
    role = session["user"]["role"]
    return render_template("help.html", role=role, title="Help – Open Port Scanner")

# =========================================================
#  API ROUTES (JSON Responses for JavaScript)
# =========================================================

@admin_bp.route("/admin/users", methods=["GET"])
def api_get_users():
    """Fetch all users as JSON for the user management page."""
    if "user" not in session or session["user"]["role"] != "admin":
        return jsonify({"error": "Unauthorized"}), 403
    return jsonify(get_all_users())

@admin_bp.route("/admin/users", methods=["POST"])
@limiter.limit("5 per minute")
def api_create_user():
    """Create a new user via JSON."""
    if "user" not in session or session["user"]["role"] != "admin":
        return jsonify({"error": "Unauthorized"}), 403

    data = request.get_json()
    username = data.get("username")
    password = data.get("password")
    
    # Capture role from frontend (default to 'user' if missing)
    role = data.get("role", "user")

    if not username or not password:
        return jsonify({"error": "Username and password required"}), 400

    # Pass the role to the DB function
    success = create_user(username, password, role)

    if not success:
        return jsonify({"error": "User already exists"}), 409
            
    log_event(
        session["user"]["username"],
        "ADD_USER",
        f"Created user '{username}' with role '{role}'"
    )

    return jsonify({"message": "User created successfully"}), 201

@admin_bp.route("/admin/users/<username>", methods=["DELETE"])
@limiter.limit("3 per minute")
def api_delete_user(username):
    """Delete a user via API."""
    if "user" not in session or session["user"]["role"] != "admin":
        return jsonify({"error": "Unauthorized"}), 403

    # We need to find the user ID from the username since delete_user takes ID
    all_users = get_all_users()
    target_user = next((u for u in all_users if u["username"] == username), None)

    if not target_user:
        return jsonify({"error": "User not found"}), 404
        
    delete_user(target_user["id"])

    log_event(
        session["user"]["username"],
        "DELETE_USER",
        f"Deleted user '{username}'"
    )
    return "", 204

@admin_bp.route("/admin/promote/<username>", methods=["POST"])
@limiter.limit("3 per minute")
def api_promote_user(username):
    """Promote a user to admin."""
    if "user" not in session or session["user"]["role"] != "admin":
        return jsonify({"error": "Unauthorized"}), 403

    all_users = get_all_users()
    target_user = next((u for u in all_users if u["username"] == username), None)
    
    if not target_user:
        return jsonify({"error": "User not found"}), 404

    update_user_role(target_user["id"], "admin")
    
    log_event(session["user"]["username"], "CHANGE_ROLE", f"Promoted '{username}' to admin")
    return jsonify({"message": f"{username} promoted to admin"})

@admin_bp.route("/admin/demote/<username>", methods=["POST"])
@limiter.limit("3 per minute")
def api_demote_user(username):
    """Demote an admin to user."""
    if "user" not in session or session["user"]["role"] != "admin":
        return jsonify({"error": "Unauthorized"}), 403

    if username == session["user"]["username"]:
        return jsonify({"error": "Cannot demote yourself"}), 400

    all_users = get_all_users()
    target_user = next((u for u in all_users if u["username"] == username), None)
    
    if not target_user:
        return jsonify({"error": "User not found"}), 404

    update_user_role(target_user["id"], "user")
    
    log_event(session["user"]["username"], "CHANGE_ROLE", f"Demoted '{username}' to user")
    return jsonify({"message": f"{username} demoted to user"})

@admin_bp.route("/admin/unlock/<username>", methods=["POST"])
@limiter.limit("10 per minute")
def api_unlock_user(username):
    """Admin manually unlocks a locked user account."""
    if "user" not in session or session["user"]["role"] != "admin":
        return jsonify({"error": "Unauthorized"}), 403

    all_users = get_all_users()
    target_user = next((u for u in all_users if u["username"] == username), None)

    if not target_user:
        return jsonify({"error": "User not found"}), 404

    admin_unlock_user(target_user["id"])

    log_event(
        session["user"]["username"],
        "UNLOCK_USER",
        f"Manually unlocked account for '{username}'"
    )
    return jsonify({"message": f"Account '{username}' has been unlocked."})

@admin_bp.route("/admin/reset_password/<username>", methods=["POST"])
@limiter.limit("5 per minute")
def api_reset_password(username):
    """Reset a user's password via API."""
    if "user" not in session or session["user"]["role"] != "admin":
        return jsonify({"error": "Unauthorized"}), 403

    data = request.get_json()
    new_password = data.get("password")
    
    if not new_password:
        return jsonify({"error": "Password required"}), 400

    all_users = get_all_users()
    target_user = next((u for u in all_users if u["username"] == username), None)
    
    if not target_user:
        return jsonify({"error": "User not found"}), 404

    admin_reset_password(target_user["id"], new_password)
    
    log_event(session["user"]["username"], "RESET_PASSWORD", f"Reset password for '{username}'")
    return jsonify({"message": "Password updated successfully"})



# =========================================================
#  LOG MANAGEMENT
# =========================================================

@admin_bp.route("/admin/logs/clear_all", methods=["POST"])
@limiter.limit("5 per hour")
def clear_all_logs_route():
    if "user" not in session or session["user"]["role"] != "admin":
        return redirect("/")

    clear_all_database_logs()

    log_event(
        session["user"]["username"],
        "CLEAR_LOGS",
        "Admin cleared the entire system audit log"
    )

    flash("System audit logs have been cleared.")
    return redirect(url_for("admin.audit_logs"))


@admin_bp.route("/admin/clear_all_data", methods=["POST"])
@limiter.limit("5 per hour")
def clear_all_data():
    """Clears the calling admin's scan history and the entire system audit log."""
    if "user" not in session or session["user"]["role"] != "admin":
        return jsonify({"error": "Unauthorized"}), 403

    admin_user = session["user"]
    conn = get_db()
    try:
        with conn.cursor() as cur:
            # 1. Clear admin's own scan history
            cur.execute("DELETE FROM scans WHERE user_id = %s", (admin_user["id"],))
        conn.commit()
        log_event(admin_user["username"], "CLEAR_SCANS", "Admin cleared their own scan history.")

        # 2. Clear all audit logs (this function handles its own commit)
        clear_all_database_logs()
        log_event(
            admin_user["username"],
            "CLEAR_LOGS",
            "Admin cleared the entire system audit log."
        )
        
        return jsonify({"message": "Admin scan history and system audit logs have been cleared."}), 200

    except Exception as e:
        conn.rollback()
        current_app.logger.error(f"Failed to clear all data: {e}")
        return jsonify({"error": "An internal error occurred."}), 500

@admin_bp.route("/admin/delete_scan/<int:scan_id>", methods=["POST"])
@limiter.limit("5 per minute")
def admin_delete_scan(scan_id):
    if "user" not in session or session["user"]["role"] != "admin":
        return jsonify({"error": "unauthorized"}), 403

    delete_scan_by_id(scan_id)

    log_event(
        session["user"]["username"],
        "DELETE_SCAN",
        f"Deleted scan ID {scan_id}"
    )

    return jsonify({"status": "ok"})


@admin_bp.route("/terms")
def terms():
    return render_template("terms.html", title="Terms & Conditions – Open Port Scanner")


@admin_bp.route("/admin/change_role/<username>", methods=["POST"])
@limiter.limit("5 per minute")
def api_change_role(username):
    """Change a user's role to student, admin, or CyberPro via modal."""
    if "user" not in session or session["user"]["role"] != "admin":
        return jsonify({"error": "Unauthorized"}), 403

    data = request.get_json()
    new_role = data.get("role")

    # Security check: Prevent admin from locking themselves out
    if username == session["user"]["username"] and new_role != "admin":
        return jsonify({"error": "You cannot demote your own account for security reasons."}), 400

    # Validation
    if new_role not in ["user", "admin", "CyberPro"]:
        return jsonify({"error": "Invalid role selection"}), 400

    all_users = get_all_users()
    target_user = next((u for u in all_users if u["username"] == username), None)
    
    if not target_user:
        return jsonify({"error": "User not found"}), 404

    update_user_role(target_user["id"], new_role)
    
    log_event(
        session["user"]["username"], 
        "CHANGE_ROLE", 
        f"Changed role of '{username}' to '{new_role}'"
    )
    return jsonify({"message": f"User '{username}' updated to {new_role}"})


# =========================================================
#  SECURITY LOGS (File-based)
# =========================================================

@admin_bp.route("/security_logs")
def security_logs():
    """Displays the contents of the file-based security_audit.log."""
    if "user" not in session or session["user"]["role"] != "admin":
        return redirect("/")

    # The log file is in the 'logs' directory in the project root.
    # current_app.root_path is the 'app' folder, so we go one level up.
    log_file_path = os.path.join(os.path.dirname(current_app.root_path), 'logs', 'security_audit.log')
    
    logs = []
    try:
        with open(log_file_path, 'r', encoding='utf-8') as f:
            # Read lines and reverse them to show the newest entries first
            logs = f.readlines()[::-1]
    except FileNotFoundError:
        flash("Security log file not found. It will be created when a security event (like a failed login) occurs.", "warning")
    except Exception as e:
        current_app.logger.error(f"Error reading security log file: {e}")
        flash("An error occurred while trying to read the security log file.", "danger")

    return render_template("security_logs.html", logs=logs, title="Security Logs – Open Port Scanner")
