# app/__init__.py

import os
from datetime import datetime, timedelta
from flask import Flask, redirect, url_for, session, render_template, request
from flask_wtf.csrf import CSRFProtect, CSRFError
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from dotenv import load_dotenv

# Import database closer
from app.db.database import close_db

# -------------------- LOAD ENVIRONMENT VARIABLES --------------------------
load_dotenv()

__version__ = "5.2.2"
__author__ = "Dean John Roach"

# ------------------------- FLASK EXTENSIONS --------------------------------

# Create extension instances WITHOUT passing `app`
csrf = CSRFProtect()
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["100 per hour"]
)


# ------------------------- APPLICATION FACTORY -----------------------------

def create_app():
    app = Flask(__name__)

    # ------------------ CONFIGURATION --------------------------------------
    secret_key = os.getenv("FLASK_SECRET_KEY")
    if not secret_key:
        raise RuntimeError("FLASK_SECRET_KEY is missing")

    app.config["SECRET_KEY"] = secret_key

    # Enhance session cookie security
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Strict"
    # Global upper bound for the cookie; real per-user timeout is enforced
    # per-request by enforce_idle_timeout() below.
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=24)

    # Send cookies only over HTTPS when enabled. Set FLASK_SESSION_SECURE=1 in
    # production behind TLS. Defaults off so local HTTP development still works.
    # (The old `ENV == "production"` check never fired: Flask removed that key.)
    app.config["SESSION_COOKIE_SECURE"] = (
        os.getenv("FLASK_SESSION_SECURE", "0").lower() in ("1", "true", "yes", "on")
    )

    # ------------------ INITIALIZE EXTENSIONS -------------------------------
    csrf.init_app(app)
    limiter.init_app(app)

    # ------------------ DATABASE SETUP --------------------------------------
    # 1. Register Teardown (Closes DB after every request)
    app.teardown_appcontext(close_db)

    # 2. Initialize Tables (Inside app context)
    from app.db.users import init_user_table, migrate_user_table, create_default_admin
    from app.db.scans import init_scan_tables
    from app.db.audit import init_audit_table

    with app.app_context():
        init_user_table()
        migrate_user_table()
        init_scan_tables()
        init_audit_table()
        create_default_admin()

    # ------------------ BLUEPRINTS ------------------------------------------
    from app.routes.auth import auth_bp
    from app.routes.scan import scan_bp
    from app.routes.settings import settings_bp
    from app.routes.export import export_bp
    from app.routes.admin import admin_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(settings_bp)
    app.register_blueprint(scan_bp)
    app.register_blueprint(export_bp)

    # ------------------ SECURITY RESPONSE HEADERS --------------------------
    @app.after_request
    def set_security_headers(response):
        # Non-breaking hardening headers.
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"

        # CSP tuned to the CURRENT architecture (inline scripts/handlers + CDNs).
        # 'unsafe-inline' is a transitional allowance; the strong end-state is to
        # externalise inline JS and drop it. object-src/base-uri/frame-ancestors
        # still add real protection regardless.
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net "
            "https://cdnjs.cloudflare.com https://unpkg.com; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net "
            "https://cdnjs.cloudflare.com https://unpkg.com; "
            "img-src 'self' data:; "
            "font-src 'self' data: https://cdn.jsdelivr.net "
            "https://cdnjs.cloudflare.com https://unpkg.com; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
        )
        return response

    # ------------------ SESSION IDLE TIMEOUT (per user) --------------------
    @app.before_request
    def enforce_idle_timeout():
        # Ignore static assets and anyone not logged in.
        if request.endpoint in (None, "static") or "user" not in session:
            return

        minutes = session.get("timeout_minutes", 60)
        now = datetime.utcnow()
        last_active = session.get("last_active")

        if last_active:
            try:
                if now - datetime.fromisoformat(last_active) > timedelta(minutes=minutes):
                    session.clear()
                    return redirect(url_for("auth.login"))
            except (ValueError, TypeError):
                pass  # malformed timestamp: fall through and reset it

        session["last_active"] = now.isoformat()
        session.permanent = True

    # ------------------ HOME ROUTE ------------------------------------------
    @app.route("/")
    def index():
        if "user" not in session:
            return redirect(url_for("auth.login"))
        return render_template("index.html")

    # ------------------ ERROR HANDLERS --------------------------------------
    @app.errorhandler(403)
    def forbidden(e):
        return render_template("errors/403.html"), 403

    @app.errorhandler(CSRFError)
    def handle_csrf_error(e):
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def not_found(e):
        return render_template("errors/404.html"), 404

    @app.errorhandler(500)
    def server_error(e):
        return render_template("errors/500.html"), 500

    return app
