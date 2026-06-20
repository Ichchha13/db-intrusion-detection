"""
Database Intrusion Detection System (DB-IDS)
--------------------------------------------
A thin Flask layer over the MySQL detection engine.

Design note (important for the viva):
  * EVERY login attempt is written to `query_logs`.
  * The DATABASE itself (BEFORE-INSERT trigger) decides if the input is an
    attack, using the regex signatures.  The app never re-implements that logic.
  * If the trigger flags the row, the app REFUSES to run the query and the
    AFTER-INSERT trigger records the attack + may auto-block the IP.
  * Real authentication uses a PARAMETERISED query, so this demo is safe to run.
    The vulnerable concatenated string is built only to be *logged and analysed*,
    never executed.  (A 'vulnerable mode' is intentionally left out for safety.)
"""

import os
from flask import Flask, request, render_template, redirect, url_for, flash
import mysql.connector
from mysql.connector import pooling

app = Flask(__name__)
app.secret_key = "ids-demo-secret"

# ---------------------------------------------------------------------------
# Database connection (override with environment variables if needed)
# ---------------------------------------------------------------------------
DB_CONFIG = {
    "host":     os.getenv("DB_HOST", "127.0.0.1"),
    "port":     int(os.getenv("DB_PORT", "3306")),
    "user":     os.getenv("DB_USER", "root"),
    "password": os.getenv("DB_PASSWORD", "root"),
    "database": os.getenv("DB_NAME", "ids_db"),
}

pool = pooling.MySQLConnectionPool(pool_name="ids_pool", pool_size=5, **DB_CONFIG)


def get_conn():
    return pool.get_connection()


def client_ip():
    """Real client IP (honours X-Forwarded-For so the simulator can spoof IPs)."""
    fwd = request.headers.get("X-Forwarded-For")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.remote_addr or "0.0.0.0"


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    return redirect(url_for("dashboard"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    username = request.form.get("username", "")
    password = request.form.get("password", "")
    ip       = client_ip()

    # The string an INSECURE app would have executed — logged for analysis only.
    vulnerable_query = (
        "SELECT * FROM app_users WHERE username = '%s' AND password = '%s'"
        % (username, password)
    )
    raw_input = f"username={username} | password={password}"

    conn = get_conn()
    cur = conn.cursor(dictionary=True)
    try:
        # 1) Gate: is this IP already blocked?
        cur.execute("SELECT fn_is_blocked(%s) AS blocked", (ip,))
        if cur.fetchone()["blocked"] == 1:
            return render_template("result.html", state="blocked", ip=ip)

        # 2) Log the attempt — triggers classify it inside the database.
        cur.execute(
            """INSERT INTO query_logs (ip_address, endpoint, raw_input, full_query)
               VALUES (%s, %s, %s, %s)""",
            (ip, "/login", raw_input, vulnerable_query),
        )
        log_id = cur.lastrowid
        conn.commit()

        # 3) Read back the verdict the trigger wrote.
        cur.execute(
            """SELECT q.is_malicious, q.severity, t.type_name
               FROM query_logs q
               LEFT JOIN attack_signatures s ON q.matched_signature_id = s.signature_id
               LEFT JOIN attack_types t      ON s.type_id = t.type_id
               WHERE q.log_id = %s""",
            (log_id,),
        )
        verdict = cur.fetchone()

        if verdict["is_malicious"] == 1:
            # Attack: refuse to run the query. Maybe the IP is now blocked.
            cur.execute("SELECT fn_is_blocked(%s) AS blocked", (ip,))
            now_blocked = cur.fetchone()["blocked"] == 1
            return render_template(
                "result.html",
                state="blocked" if now_blocked else "attack",
                ip=ip,
                attack_type=verdict["type_name"],
                severity=verdict["severity"],
            )

        # 4) Clean input -> authenticate SAFELY with a parameterised query.
        cur.execute(
            "SELECT user_id, role FROM app_users WHERE username=%s AND password=%s",
            (username, password),
        )
        user = cur.fetchone()
        state = "success" if user else "failed"
        return render_template("result.html", state=state, ip=ip, username=username)
    finally:
        cur.close()
        conn.close()


@app.route("/dashboard")
def dashboard():
    conn = get_conn()
    cur = conn.cursor(dictionary=True)
    try:
        cur.execute("SELECT * FROM vw_kpi")
        kpi = cur.fetchone()

        cur.execute("SELECT * FROM vw_attack_summary")
        summary = cur.fetchall()

        cur.execute("SELECT * FROM vw_top_attackers LIMIT 10")
        attackers = cur.fetchall()

        cur.execute("SELECT * FROM vw_recent_attacks LIMIT 20")
        recent = cur.fetchall()

        cur.execute("SELECT * FROM vw_active_blocks")
        blocks = cur.fetchall()

        return render_template(
            "dashboard.html",
            kpi=kpi, summary=summary, attackers=attackers,
            recent=recent, blocks=blocks,
        )
    finally:
        cur.close()
        conn.close()


if __name__ == "__main__":
    # Port 5000 is used by macOS AirPlay Receiver, so default to 5001.
    # Override with:  PORT=5050 python app.py
    port = int(os.getenv("PORT", "5001"))
    app.run(debug=True, host="0.0.0.0", port=port)
