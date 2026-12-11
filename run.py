import logging
from logging.handlers import RotatingFileHandler
from werkzeug.middleware.proxy_fix import ProxyFix
import os
import sys
from app import create_app

# --- Logger Configuration ---
# 1. Set up formatter as requested
log_formatter = logging.Formatter('[%(asctime)s] %(levelname)s - %(message)s')

# 2. Create a 'logs' directory in the project root if it doesn't exist
log_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'logs')
if not os.path.exists(log_dir):
    os.makedirs(log_dir)

# 3. Set up RotatingFileHandler for security audits
log_file_path = os.path.join(log_dir, 'security_audit.log')
file_handler = RotatingFileHandler(
    log_file_path,
    maxBytes=1*1024*1024,  # 1 MB
    backupCount=5
)
file_handler.setFormatter(log_formatter)

# 4. Set up StreamHandler for console output during development
stream_handler = logging.StreamHandler(sys.stdout)
stream_handler.setFormatter(log_formatter)

# 5. Get the root logger and configure it
root_logger = logging.getLogger()
root_logger.setLevel(logging.WARNING)  # Set the minimum level to WARNING
root_logger.addHandler(file_handler)
root_logger.addHandler(stream_handler)

app = create_app()
 
# Apply ProxyFix to ensure request.remote_addr gives the real IP behind a proxy
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

# The following is for DEVELOPMENT ONLY.
# Do NOT run in production with debug=True.
#
# For production, use a WSGI server like Gunicorn:
# gunicorn --workers 4 --bind 0.0.0.0:5050 "run:app"
#
# The 'app' in "run:app" refers to the 'app' variable in this file (run.py).
if __name__ == "__main__":
    # SECURITY: never hard-code debug=True or bind to all interfaces.
    # The Werkzeug debugger exposes an interactive console (arbitrary code
    # execution) and 0.0.0.0 publishes the app on every network interface.
    # These are now driven by environment variables and default to SAFE
    # values: debugger OFF, loopback-only. To develop locally with the
    # debugger, run:  FLASK_DEBUG=1 python run.py
    debug_enabled = os.getenv("FLASK_DEBUG", "0").lower() in ("1", "true", "yes", "on")
    host = os.getenv("FLASK_HOST", "127.0.0.1")
    port = int(os.getenv("FLASK_RUN_PORT", "5555"))

    app.run(debug=debug_enabled, host=host, port=port)
    