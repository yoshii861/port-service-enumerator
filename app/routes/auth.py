import logging
import re
from flask import Blueprint, render_template, request, redirect, url_for, session, flash

# Defence-in-depth against stored XSS / injection via usernames.
# Allowlist: letters, digits, and . _ - only, 3–30 chars.
USERNAME_RE = re.compile(r'^[A-Za-z0-9_.-]{3,30}$')

from app.db.users import (
    authenticate, create_user, update_username, update_password,
    get_login_status, record_failed_login, reset_login_attempts,
    MAX_FAILED_ATTEMPTS, LOCKOUT_MINUTES
)
from app.db.audit import log_event
from app import limiter

# Get a logger for this module. It will inherit the root logger's configuration.
logger = logging.getLogger(__name__)

auth_bp = Blueprint('auth', __name__)

@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        # --- LOCKOUT CHECK ---
        status = get_login_status(username)
        if status and status['is_locked']:
            mins = status['minutes_remaining']
            flash(
                f'Account locked after too many failed attempts. '
                f'Try again in {mins} minute(s).',
                'danger'
            )
            logger.warning(
                f"Login attempt on locked account '{username}' from IP {request.remote_addr}"
            )
            return render_template('login.html', title="Login – Open Port Scanner"), 403

        user = authenticate(username, password)

        if user:
            # --- SUCCESSFUL LOGIN ---
            reset_login_attempts(username)
            session.permanent = True
            session['user'] = {
                'id': user['id'],
                'username': user['username'],
                'role': user['role']
            }
            log_event(username, 'LOGIN', f"User '{username}' logged in successfully.")
            flash('You have been logged in!', 'success')
            return redirect(url_for('scan.dashboard'))
        else:
            # --- FAILED LOGIN ---
            just_locked = record_failed_login(username)
            logger.warning(
                f"Failed authentication attempt for user '{username}' from IP {request.remote_addr}"
            )
            if just_locked:
                flash(
                    f'Too many failed attempts. Account locked for {LOCKOUT_MINUTES} minutes.',
                    'danger'
                )
                log_event(
                    username, 'ACCOUNT_LOCKED',
                    f"Account locked after {MAX_FAILED_ATTEMPTS} failed attempts "
                    f"from IP {request.remote_addr}"
                )
            else:
                flash('Invalid username or password.', 'danger')
            return render_template('login.html', title="Login – Open Port Scanner"), 401

    return render_template("login.html")


@auth_bp.route("/logout")
def logout():
    if "user" in session:
        log_event(session["user"]["username"], "LOGOUT", f"User logged out.")
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("auth.login"))


@auth_bp.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def register():
    if request.method == "POST":

        if "accept_terms" not in request.form:
            flash("You must accept the Terms & Conditions", "danger")
            return redirect(url_for("auth.register"))

        username = request.form["username"].strip()

        if not USERNAME_RE.fullmatch(username):
            flash("Username must be 3–30 characters using only letters, numbers, and . _ -", "danger")
            return redirect(url_for("auth.register"))

        if create_user(username, request.form["password"]):
            log_event(username, "REGISTER", "User account created")
            flash("Account created", "success")
            return redirect(url_for("auth.login"))

        flash("User Account already exists", "danger")
        return redirect(url_for("auth.register"))
    

    return render_template("register.html", title="Register – Open Port Scanner")



@auth_bp.route("/change_username", methods=["GET", "POST"])
@limiter.limit("10 per hour")
def change_username():
    if "user" not in session:
        return redirect(url_for("auth.login"))

    if request.method == "POST":
        new_username = (request.form.get("new_username") or "").strip()

        if not USERNAME_RE.fullmatch(new_username):
            flash("Username must be 3–30 characters using only letters, numbers, and . _ -", "danger")
            return redirect(url_for("auth.change_username"))

        success = update_username(session["user"]["id"], new_username)

        if not success:
            flash("Username already exists", "danger")
            return redirect(url_for("auth.change_username"))

        old_username = session["user"]["username"]
        session["user"]["username"] = new_username
        session.modified = True

        log_event(old_username, "CHANGE_USERNAME", f"Changed username to {new_username}")

        flash("Username updated successfully", "success")
        return redirect(url_for("admin.profile_dashboard"))

    return render_template("change_username.html", title="Change Username – Open Port Scanner")


@auth_bp.route("/profile_change_password", methods=["GET", "POST"])
@limiter.limit("5 per hour")
def change_password():
    if "user" not in session:
        return redirect(url_for("auth.login"))

    if request.method == "POST":
        new_password = request.form.get("password")

        if not new_password or len(new_password) < 8:
            flash("Password must be at least 8 characters.", "danger")
            return redirect(url_for("auth.change_password"))

        update_password(session["user"]["id"], new_password)

        log_event(session["user"]["username"], "CHANGE_PASSWORD", "User changed their password.")

        flash("Password updated successfully", "success")
        return redirect(url_for("admin.profile_dashboard"))

    return render_template("profile_change_password.html", title="Change Password – Open Port Scanner")
