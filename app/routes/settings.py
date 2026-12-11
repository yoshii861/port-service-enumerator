from flask import Blueprint, render_template, session, redirect, url_for, request, jsonify, current_app, send_file
from werkzeug.security import check_password_hash
from app.db.users import get_db, delete_user
from app.db.scans import get_scans
from app.db.audit import log_event
from app import limiter
import json
import io
from datetime import datetime

settings_bp = Blueprint('settings', __name__)

# Helper to verify password
def verify_password(username, password):
    from app.db.users import get_db
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("SELECT password FROM users WHERE username = %s", (username,))
        user = cur.fetchone()
        
    if user and check_password_hash(user['password'], password):
        return True
    return False

@settings_bp.route('/settings')
def settings_page():
    if 'user' not in session:
        return redirect(url_for('auth.login'))

    logging_enabled = current_app.config.get('LOGGING_ENABLED', True)
    
    # Per-user timeout, read from this user's session (default 60 min)
    current_timeout = session.get('timeout_minutes', 60)
    
    return render_template('settings.html',
                           logging_enabled=logging_enabled,
                           current_timeout=current_timeout,
                           title="Settings – Open Port Scanner")

@settings_bp.route('/settings/delete_account', methods=['POST'])
@limiter.limit("3 per minute")
def delete_account():
    if 'user' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    data = request.get_json()
    password = data.get('password')

    username = session["user"]["username"]
    user_id = session["user"]["id"]

    if not verify_password(username, password):
        return jsonify({'error': 'Incorrect password.'}), 403
    
    log_event(
        session["user"]["username"],
        "ACCOUNT_DELETED",
        "User deleted their account."
    )

    delete_user(user_id)
    
    session.clear()
    return jsonify({'message': 'Account deleted successfully.'}), 200


@settings_bp.route('/settings/export_data')
@limiter.limit("5 per hour")
def export_data():
    if 'user' not in session:
        return redirect(url_for('auth.login'))

    user = session['user']
    username = user['username']
    
    # Fetch all scan data for the logged-in user
    all_user_scans = get_scans(user)

    mem = io.BytesIO()
    # Use default=str to handle non-serializable types like datetime
    mem.write(json.dumps(all_user_scans, indent=4, default=str).encode('utf-8'))
    mem.seek(0)

    log_event(username, "EXPORT_DATA", f"User exported {len(all_user_scans)} scan records.")

    return send_file(
        mem,
        as_attachment=True,
        download_name=f"{username}_scan_export_{datetime.now().strftime('%Y%m%d')}.json",
        mimetype='application/json'
    )

@settings_bp.route('/settings/update_timeout', methods=['POST'])
def update_timeout():
    if 'user' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    data = request.get_json(silent=True) or {}
    try:
        minutes = int(data.get('minutes', 60))
    except (TypeError, ValueError):
        return jsonify({'error': 'Invalid timeout value.'}), 400

    minutes = max(5, min(minutes, 1440))

    # Per-user setting: store in THIS session only, never mutate global app config.
    session['timeout_minutes'] = minutes
    session['last_active'] = datetime.utcnow().isoformat()
    session.permanent = True

    return jsonify({'message': f'Timeout updated to {minutes} minutes.'})
