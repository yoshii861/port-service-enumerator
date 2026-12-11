from datetime import datetime
from app.db.database import get_db

def init_audit_table():
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS audit_log (
                id SERIAL PRIMARY KEY,
                timestamp TIMESTAMP,
                "user" TEXT,
                action TEXT,
                details TEXT
            )
        """)
        conn.commit()

def log_event(user, action, details=""):
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO audit_log
            (timestamp, "user", action, details)
            VALUES (%s, %s, %s, %s)
        """, (
            datetime.now(),
            user,
            action,
            details
        ))
        conn.commit()

def get_audit_summary():
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT action, COUNT(*) as count
            FROM audit_log
            GROUP BY action
        """)
        rows = cur.fetchall()
    return [dict(r) for r in rows]

def get_all_logs(limit=1000):
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT %s",
            (limit,)
        )
        rows = cur.fetchall()
    return [dict(r) for r in rows]

def clear_all_database_logs():
    try:
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("TRUNCATE audit_log RESTART IDENTITY;")
            conn.commit()
        return True
    except Exception as e:
        print("Error clearing logs:", e)
        return False
