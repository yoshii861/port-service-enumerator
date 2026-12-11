# update_db.py
import sqlite3

DB_FILE = "users.db"

def add_role_column():
    conn = sqlite3.connect(DB_FILE)
    try:
        # This adds the 'role' column with a default value of 'user'
        conn.execute("ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'user'")
        conn.commit()
        print("Success: 'role' column added.")
    except sqlite3.OperationalError as e:
        print(f"Note: {e} (Column might already exist)")
    finally:
        conn.close()

if __name__ == "__main__":
    add_role_column()
