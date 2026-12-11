# app/db/database.py
import psycopg2
from psycopg2.extras import RealDictCursor
from flask import g
import os

def get_db():
    """
    Establishes a connection to the PostgreSQL database.
    Checks DATABASE_URL first (Production), then falls back to individual env vars.
    """
    if 'db' not in g:
        database_url = os.getenv("DATABASE_URL")
        
        if database_url:
            # Connect using the full URL
            g.db = psycopg2.connect(
                database_url, 
                cursor_factory=RealDictCursor
            )
        else:
            # Fallback to individual credentials
            db_pass = os.getenv("DB_PASS")
            if not db_pass:
                raise RuntimeError("DB_PASS is not set. Add it to your .env file (see README).")
            g.db = psycopg2.connect(
                host=os.getenv("DB_HOST", "localhost"),
                database=os.getenv("DB_NAME", "security_app"),
                user=os.getenv("DB_USER", "postgres"),
                password=db_pass,
                cursor_factory=RealDictCursor
            )
            
    return g.db

def close_db(e=None):
    """Closes the connection after the request ends."""
    db = g.pop('db', None)
    if db is not None:
        db.close()
