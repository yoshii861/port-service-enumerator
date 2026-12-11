import logging
import psycopg2
from datetime import datetime
from app.db.database import get_db

# ==========================
# SCHEMA INITIALIZATION
# ==========================

def init_scan_tables():
    """
    Initialize all scan-related tables for PostgreSQL.
    """
    conn = get_db()
    with conn.cursor() as cur:

        cur.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                target_ip TEXT NOT NULL,
                timestamp TIMESTAMP NOT NULL,
                os_fingerprint TEXT,
                confidence INTEGER,
                risk TEXT,
                explanation TEXT,
                advice TEXT
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS scan_ports (
                id SERIAL PRIMARY KEY,
                scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                port INTEGER NOT NULL,
                protocol TEXT DEFAULT 'tcp',
                service TEXT,
                state TEXT DEFAULT 'open'
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS scan_service_versions (
                id SERIAL PRIMARY KEY,
                port_id INTEGER NOT NULL REFERENCES scan_ports(id) ON DELETE CASCADE,
                product TEXT,
                version TEXT,
                banner TEXT
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS scan_http_headers (
                id SERIAL PRIMARY KEY,
                port_id INTEGER NOT NULL REFERENCES scan_ports(id) ON DELETE CASCADE,
                header_name TEXT,
                header_value TEXT
            )
        """)

        conn.commit()


# ==========================
# SCAN CREATION
# ==========================

def create_scan(user_id, target_ip, os_fingerprint, confidence, ports_data, risk=None, explanation=None, advice=None):
    conn = get_db()

    try:
        with conn.cursor() as cur:
            # 1. Insert Scan and get ID (Postgres uses RETURNING, not lastrowid)
            cur.execute("""
                INSERT INTO scans (
                    user_id, target_ip, timestamp, os_fingerprint, 
                    confidence, risk, explanation, advice
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id
            """, (
                user_id,
                target_ip,
                datetime.utcnow(),
                os_fingerprint,
                confidence,
                risk,
                explanation,
                advice
            ))

            scan_id = cur.fetchone()['id']

            # 2. Insert Ports
            for p in ports_data:
                cur.execute("""
                    INSERT INTO scan_ports (scan_id, port, service)
                    VALUES (%s, %s, %s)
                    RETURNING id
                """, (
                    scan_id,
                    p["port"],
                    p.get("service")
                ))

                port_id = cur.fetchone()['id']

                # 3. Insert Versions
                if p.get("version") or p.get("banner"):
                    cur.execute("""
                        INSERT INTO scan_service_versions (port_id, product, version, banner)
                        VALUES (%s, %s, %s, %s)
                    """, (
                        port_id,
                        p.get("service"),
                        p.get("version"),
                        p.get("banner")
                    ))

                # 4. Insert Headers
                headers = p.get("headers") or {}
                for name, value in headers.items():
                    cur.execute("""
                        INSERT INTO scan_http_headers (port_id, header_name, header_value)
                        VALUES (%s, %s, %s)
                    """, (
                        port_id,
                        name,
                        value
                    ))

            # ✅ CRITICAL: persist scan to history
            conn.commit()
            return scan_id
            
    except Exception as e:
        conn.rollback()
        logging.error("Error creating scan: %s", e)
        raise e


# ==========================
# QUERY HELPERS
# ==========================

def get_scans(user):
    # Uses STRING_AGG instead of GROUP_CONCAT
    query = """
        SELECT
            s.id,
            s.user_id,
            s.target_ip,
            s.timestamp,
            s.os_fingerprint,
            s.confidence,
            s.risk,
            s.explanation,
            s.advice,
            agg.open_ports,
            agg.services,
            agg.versions
        FROM scans s
        LEFT JOIN (
            SELECT
                sp.scan_id,
                STRING_AGG(sp.port::text, ',') AS open_ports,
                STRING_AGG(COALESCE(sp.service, 'Unknown'), ',') AS services,
                STRING_AGG(COALESCE(v.version, v.banner, ''), ',') AS versions
            FROM scan_ports sp
            LEFT JOIN scan_service_versions v ON sp.id = v.port_id
            GROUP BY sp.scan_id
        ) agg ON s.id = agg.scan_id
        {where_clause}
        ORDER BY s.timestamp DESC
    """

    params = ()
    where_clause = ""

    if user["role"] != "admin":
        where_clause = "WHERE s.user_id = %s"
        params = (user["id"],)

    conn = get_db()
    with conn.cursor() as cur:
        cur.execute(query.format(where_clause=where_clause), params)
        rows = cur.fetchall()

    return [dict(r) for r in rows]


def get_scans_filtered(user, search=None, risk=None, page=1, per_page=25):
    """Filtered, paginated version of get_scans. Used by the scan history page."""
    conditions, params = [], []

    if user["role"] != "admin":
        conditions.append("s.user_id = %s")
        params.append(user["id"])

    if search:
        conditions.append("(s.target_ip ILIKE %s OR s.os_fingerprint ILIKE %s OR u.username ILIKE %s)")
        params += [f"%{search}%", f"%{search}%", f"%{search}%"]

    if risk:
        conditions.append("LOWER(s.risk) = %s")
        params.append(risk.lower())

    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
    offset = (page - 1) * per_page

    query = """
        SELECT s.id, s.user_id, u.username, s.target_ip, s.timestamp, s.os_fingerprint,
               s.confidence, s.risk, s.explanation, s.advice,
               agg.open_ports, agg.services, agg.versions
        FROM scans s
        JOIN users u ON s.user_id = u.id
        LEFT JOIN (
            SELECT sp.scan_id,
                   STRING_AGG(sp.port::text, ',') AS open_ports,
                   STRING_AGG(COALESCE(sp.service, 'Unknown'), ',') AS services,
                   STRING_AGG(COALESCE(v.version, v.banner, ''), ',') AS versions
            FROM scan_ports sp
            LEFT JOIN scan_service_versions v ON sp.id = v.port_id
            GROUP BY sp.scan_id
        ) agg ON s.id = agg.scan_id
        {where}
        ORDER BY s.timestamp DESC
        LIMIT %s OFFSET %s
    """.format(where=where)

    conn = get_db()
    with conn.cursor() as cur:
        cur.execute(query, params + [per_page, offset])
        return [dict(r) for r in cur.fetchall()]


def count_scans_filtered(user, search=None, risk=None):
    """Count scans matching filter criteria — used to compute total pages."""
    conditions, params = [], []

    if user["role"] != "admin":
        conditions.append("s.user_id = %s")
        params.append(user["id"])

    if search:
        conditions.append("(s.target_ip ILIKE %s OR s.os_fingerprint ILIKE %s OR u.username ILIKE %s)")
        params += [f"%{search}%", f"%{search}%", f"%{search}%"]

    if risk:
        conditions.append("LOWER(s.risk) = %s")
        params.append(risk.lower())

    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""

    conn = get_db()
    with conn.cursor() as cur:
        cur.execute(f"SELECT COUNT(*) AS total FROM scans s JOIN users u ON s.user_id = u.id {where}", params)
        result = cur.fetchone()
    return result['total'] if result else 0


def get_all_scans_with_usernames():
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT
                s.id,
                s.target_ip,
                s.timestamp,
                s.os_fingerprint,
                s.confidence,
                s.risk,
                u.username,
                STRING_AGG(sp.port::text, ',') AS open_ports,
                STRING_AGG(COALESCE(sp.service, 'Unknown'), ',') AS services,
                STRING_AGG(COALESCE(v.version, ''), ',') AS versions
            FROM scans s
            JOIN users u ON s.user_id = u.id
            LEFT JOIN scan_ports sp ON s.id = sp.scan_id
            LEFT JOIN scan_service_versions v ON sp.id = v.port_id
            GROUP BY s.id, u.username
            ORDER BY s.timestamp DESC
        """)
        rows = cur.fetchall()

    return [dict(r) for r in rows]


def get_scan_details(scan_id):
    conn = get_db()
    with conn.cursor() as cur:

        cur.execute("""
            SELECT * FROM scans WHERE id = %s
        """, (scan_id,))
        scan = cur.fetchone()

        cur.execute("""
            SELECT
                p.id,
                p.port,
                p.service,
                v.version,
                v.banner
            FROM scan_ports p
            LEFT JOIN scan_service_versions v ON p.id = v.port_id
            WHERE p.scan_id = %s
        """, (scan_id,))
        ports = cur.fetchall()

        cur.execute("""
            SELECT
                h.port_id,
                h.header_name,
                h.header_value
            FROM scan_http_headers h
            JOIN scan_ports p ON h.port_id = p.id
            WHERE p.scan_id = %s
        """, (scan_id,))
        headers = cur.fetchall()

    return {
        "scan": dict(scan) if scan else None,
        "ports": [dict(p) for p in ports],
        "headers": [dict(h) for h in headers]
    }


def clear_user_scans(user_id):
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("DELETE FROM scans WHERE user_id = %s", (user_id,))
        conn.commit()


# ==========================
# ANALYTICS
# ==========================

def get_user_scan_stats():
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT
                u.username,
                COUNT(s.id) AS scan_count,
                AVG(s.confidence) AS avg_confidence,
                SUM(CASE WHEN s.risk = 'High' THEN 1 ELSE 0 END) AS high_risk_scans
            FROM scans s
            JOIN users u ON s.user_id = u.id
            GROUP BY u.username
            ORDER BY scan_count DESC
        """)
        rows = cur.fetchall()

    return [dict(r) for r in rows]


def get_risk_overview():
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT risk, COUNT(*) AS count
            FROM scans
            GROUP BY risk
        """)
        totals = cur.fetchall()

        cur.execute("""
            SELECT target_ip, COUNT(*) AS hits
            FROM scans
            WHERE risk IN ('High', 'Critical')
            GROUP BY target_ip
            ORDER BY hits DESC
            LIMIT 5
        """)
        top_targets = cur.fetchall()

    return {
        "risk_totals": [dict(r) for r in totals],
        "top_targets": [dict(t) for t in top_targets],
    }
    
def delete_scan_by_id(scan_id):
    conn = get_db()
    with conn.cursor() as cur:
        # Cascade handles this, but manual cleanup is safe
        cur.execute("DELETE FROM scan_service_versions WHERE port_id IN (SELECT id FROM scan_ports WHERE scan_id = %s)", (scan_id,))
        cur.execute("DELETE FROM scan_ports WHERE scan_id = %s", (scan_id,))
        cur.execute("DELETE FROM scans WHERE id = %s", (scan_id,))
        conn.commit()
        
def get_user_scan_trend(user_id, days=30):
    """Daily scan counts for the given user over the last `days` days, zero-filled.
    Used for the scan activity trend chart on the dashboard."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT d.day::date AS day, COUNT(s.id) AS count
            FROM generate_series(
                (CURRENT_DATE - %s::int)::timestamp,
                CURRENT_DATE::timestamp,
                INTERVAL '1 day'
            ) AS d(day)
            LEFT JOIN scans s ON s.timestamp::date = d.day::date AND s.user_id = %s
            GROUP BY d.day
            ORDER BY d.day
        """, (days - 1, user_id))
        rows = cur.fetchall()
    return [dict(r) for r in rows]


def get_profile_scan_stats(user_id):
    """All stats scoped strictly to the given user — never leaks other users' data."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT
                COUNT(*)                          AS total_scans,
                MAX(timestamp)                    AS last_scan,
                (
                    SELECT target_ip FROM scans
                    WHERE user_id = %s
                    GROUP BY target_ip ORDER BY COUNT(*) DESC LIMIT 1
                )                                 AS most_scanned_ip,
                (
                    SELECT risk FROM scans
                    WHERE user_id = %s AND risk IS NOT NULL
                    GROUP BY risk ORDER BY COUNT(*) DESC LIMIT 1
                )                                 AS most_common_risk,
                (
                    SELECT COUNT(*) FROM scan_ports sp
                    JOIN scans s2 ON sp.scan_id = s2.id
                    WHERE s2.user_id = %s
                )                                 AS total_ports_found
            FROM scans
            WHERE user_id = %s
        """, (user_id, user_id, user_id, user_id))
        summary = dict(cur.fetchone())

        cur.execute("""
            SELECT risk, COUNT(*) AS count
            FROM scans
            WHERE user_id = %s AND risk IS NOT NULL
            GROUP BY risk
            ORDER BY count DESC
        """, (user_id,))
        risk_breakdown = [dict(r) for r in cur.fetchall()]

    summary["risk_breakdown"] = risk_breakdown
    return summary

def get_scan_chart_data():
    conn = get_db()
    with conn.cursor() as cur:
        # Postgres: Cast to date
        cur.execute("""
            SELECT timestamp::date as day, COUNT(*) as count
            FROM scans
            GROUP BY day
            ORDER BY day
        """)
        total_by_day = cur.fetchall()

        cur.execute("""
            SELECT sp.port, COUNT(*) as count
            FROM scan_ports sp
            GROUP BY sp.port
            ORDER BY count DESC
            LIMIT 10
        """)
        top_ports = cur.fetchall()

        cur.execute("""
            SELECT risk, COUNT(*) as count
            FROM scans
            GROUP BY risk
        """)
        risk_breakdown = cur.fetchall()

    return {
        "scans_per_day": [dict(r) for r in total_by_day],
        "top_ports": [dict(r) for r in top_ports],
        "risk_counts": [dict(r) for r in risk_breakdown]
    }
