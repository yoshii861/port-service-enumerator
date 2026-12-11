from werkzeug.security import generate_password_hash, check_password_hash
import os
from app.db.database import get_db

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15

def init_user_table():
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                role TEXT DEFAULT 'user'
            )
        """)
        conn.commit()

def migrate_user_table():
    """Idempotently add lockout columns to the users table."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            ALTER TABLE users
            ADD COLUMN IF NOT EXISTS failed_attempts INTEGER NOT NULL DEFAULT 0,
            ADD COLUMN IF NOT EXISTS locked_until TIMESTAMP DEFAULT NULL
        """)
        conn.commit()

def get_login_status(username):
    """Return lockout state for a username, or None if the user doesn't exist."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT failed_attempts,
                   locked_until IS NOT NULL AND locked_until > NOW() AS is_locked,
                   GREATEST(0, CEIL(EXTRACT(EPOCH FROM (locked_until - NOW())) / 60))::int
                       AS minutes_remaining
            FROM users WHERE username = %s
        """, (username,))
        row = cur.fetchone()
    return dict(row) if row else None

def record_failed_login(username):
    """Increment failed attempts and lock the account if the threshold is reached.
    If a previous lockout has expired, the counter resets to 1 (this attempt).
    Returns True if the account is now locked."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            UPDATE users
            SET
                failed_attempts = CASE
                    WHEN locked_until IS NOT NULL AND locked_until <= NOW() THEN 1
                    ELSE failed_attempts + 1
                END,
                locked_until = CASE
                    WHEN locked_until IS NOT NULL AND locked_until <= NOW() THEN NULL
                    WHEN failed_attempts + 1 >= %s THEN NOW() + (%s * INTERVAL '1 minute')
                    ELSE locked_until
                END
            WHERE username = %s
            RETURNING locked_until IS NOT NULL AND locked_until > NOW() AS is_locked
        """, (MAX_FAILED_ATTEMPTS, LOCKOUT_MINUTES, username))
        row = cur.fetchone()
        conn.commit()
    return bool(row and row["is_locked"])

def reset_login_attempts(username):
    """Clear failed attempt counter and lockout on successful login."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE username = %s",
            (username,)
        )
        conn.commit()

def admin_unlock_user(user_id):
    """Admin manually clears the lockout for a user."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = %s",
            (user_id,)
        )
        conn.commit()

def no_duplicate_username(username, exclude_user_id=None):
    """Returns True if no other user already has this username."""
    conn = get_db()
    with conn.cursor() as cur:
        if exclude_user_id is not None:
            cur.execute(
                "SELECT id FROM users WHERE username = %s AND id != %s",
                (username.strip(), exclude_user_id)
            )
        else:
            cur.execute("SELECT id FROM users WHERE username = %s", (username.strip(),))
        existing = cur.fetchone()
    return existing is None

def create_user(username, password, role="user"):
    try:
        if not no_duplicate_username(username):
            return False

        conn = get_db()
        with conn.cursor() as cur:

            hashed_pw = generate_password_hash(password, method="scrypt")

            cur.execute(
                "INSERT INTO users (username, password, role) VALUES (%s, %s, %s)",
                (
                    username.strip(), 
                    hashed_pw,
                    role # Insert the role here
                )
            )
            conn.commit()
        return True
    except Exception as e:
        print(f"Create user error: {e}")
        return False

def authenticate(username, password):
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM users WHERE username = %s", (username.strip(),))
        user = cur.fetchone()
    if user and check_password_hash(user["password"], password):
        return dict(user)
    return None

def get_all_users():
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id, username, role, failed_attempts,
                   locked_until IS NOT NULL AND locked_until > NOW() AS is_locked
            FROM users
        """)
        rows = cur.fetchall()
    return [dict(r) for r in rows]

def delete_user(user_id):
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("DELETE FROM users WHERE id = %s", (user_id,))
        conn.commit()

def update_user_role(user_id, role):
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("UPDATE users SET role = %s WHERE id = %s", (role, user_id))
        conn.commit()

def admin_reset_password(user_id, new_password):
    hashed = generate_password_hash(new_password, method="pbkdf2:sha256", salt_length=16)
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("UPDATE users SET password = %s WHERE id = %s", (hashed, user_id))
        conn.commit()
        
def get_username_by_id(user_id):
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("SELECT username FROM users WHERE id = %s", (user_id,))
        row = cur.fetchone()
    return row["username"] if row else "unknown"
    
def update_username(user_id, new_username):
    try:
        if not no_duplicate_username(new_username, exclude_user_id=user_id):
            return False

        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("UPDATE users SET username=%s WHERE id=%s", (new_username, user_id))
            conn.commit()
        return True
    except:
        return False

def update_password(user_id, new_password):
    hashed = generate_password_hash(new_password, method="pbkdf2:sha256")
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("UPDATE users SET password=%s WHERE id=%s", (hashed, user_id))
        conn.commit()

def create_default_admin():
    try:
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM users WHERE username = %s", ('admin',))
            user = cur.fetchone()
            if not user:
                # Get password from environment variable, with a fallback and a warning
                admin_pass = os.getenv("DEFAULT_ADMIN_PASS")
                print("⚠️  No admin found. Creating default 'admin' user...")

                if not admin_pass:
                    raise RuntimeError("DEFAULT_ADMIN_PASS is not set. Add it to your .env file (see README).")
                if len(admin_pass) < 12:
                    print("SECURITY WARNING: DEFAULT_ADMIN_PASS is shorter than 12 characters. Use a longer, unique password.")

                hashed_pw = generate_password_hash(admin_pass, method="scrypt")
                cur.execute("INSERT INTO users (username, password, role) VALUES (%s, %s, %s)", ('admin', hashed_pw, 'admin'))
                conn.commit()
                print("✅ Default admin created")

            else:
                print("✅️  Admin user already exists. Skipping creation.")
    except Exception as e:
        print(f"❌ Error creating default admin: {e}")
