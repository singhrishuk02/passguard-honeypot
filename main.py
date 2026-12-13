import json
import math
import os
import re
import sqlite3
import time
import urllib.error
import urllib.request
from collections import defaultdict, deque
from datetime import datetime, timezone
from flask import Flask, jsonify, render_template, request
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "honeypot_app.db")
ALERT_LOG_PATH = os.path.join(BASE_DIR, "dispatched_alerts.log")

# Rate-limiting configuration (sliding window per client IP + username)
RATE_LIMIT_MAX_ATTEMPTS = 5
RATE_LIMIT_WINDOW_SECONDS = 60

# Optional webhook URL via environment variable (e.g., Slack/Discord/custom alert endpoint)
ALERT_WEBHOOK_URL = os.environ.get("HONEYPOT_WEBHOOK_URL", "").strip()

# In-memory attempt timestamps keyed by "<ip>:<username_lower>"
attempt_history: dict[str, deque[float]] = defaultdict(deque)


def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS honeypot_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                device TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                reason TEXT NOT NULL,
                delivery_status TEXT NOT NULL
            )
            """
        )
        conn.commit()


def evaluate_password(password: str) -> dict:
    pool_size = 0
    checks = {
        "length_8_plus": len(password) >= 8,
        "lowercase": bool(re.search(r"[a-z]", password)),
        "uppercase": bool(re.search(r"[A-Z]", password)),
        "digit": bool(re.search(r"\d", password)),
        "special": bool(re.search(r"[^A-Za-z0-9]", password)),
    }

    if checks["lowercase"]:
        pool_size += 26
    if checks["uppercase"]:
        pool_size += 26
    if checks["digit"]:
        pool_size += 10
    if checks["special"]:
        pool_size += 32

    entropy = round(len(password) * math.log2(pool_size), 2) if (password and pool_size > 0) else 0.0

    score = sum(checks.values())
    if len(password) >= 12 and entropy >= 60:
        score = min(5, score + 1)

    if not password:
        rating = "None"
    elif entropy < 35 or score <= 2:
        rating = "Weak"
    elif entropy < 60 or score <= 4:
        rating = "Moderate"
    else:
        rating = "Strong"

    feedback = []
    if not checks["length_8_plus"]:
        feedback.append("Use at least 8 characters.")
    if not checks["lowercase"]:
        feedback.append("Add lowercase letters (a-z).")
    if not checks["uppercase"]:
        feedback.append("Add uppercase letters (A-Z).")
    if not checks["digit"]:
        feedback.append("Add numeric digits (0-9).")
    if not checks["special"]:
        feedback.append("Add special characters (!@#$...).")
    if not feedback:
        feedback.append("Password meets complexity and entropy checks.")

    return {
        "entropy": entropy,
        "rating": rating,
        "checks": checks,
        "feedback": feedback,
    }


def get_client_ip() -> str:
    forwarded_for = request.headers.get("X-Forwarded-For", "")
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()
    return request.remote_addr or "Unknown"


def get_device_info() -> str:
    return request.headers.get("User-Agent", "Unknown Device")


def get_utc_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def check_rate_limit(ip_address: str, username: str) -> tuple[bool, int]:
    """Returns (is_allowed, retry_after_seconds)."""
    now = time.monotonic()
    key = f"{ip_address}:{username.lower()}"
    window = attempt_history[key]

    while window and (now - window[0]) >= RATE_LIMIT_WINDOW_SECONDS:
        window.popleft()

    if len(window) >= RATE_LIMIT_MAX_ATTEMPTS:
        retry_after = max(1, int(RATE_LIMIT_WINDOW_SECONDS - (now - window[0])))
        return False, retry_after

    window.append(now)
    return True, 0


def dispatch_alert(alert_entry: dict) -> str:
    """Dispatches alert locally to dispatched_alerts.log and optionally to HONEYPOT_WEBHOOK_URL."""
    statuses = []

    try:
        with open(ALERT_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(alert_entry) + "\n")
        statuses.append("LOGGED_LOCALLY")
    except OSError as exc:
        statuses.append(f"LOG_FAILED({exc})")

    if ALERT_WEBHOOK_URL:
        payload = json.dumps(
            {
                "text": (
                    f"[Honeypot Alert] Target: {alert_entry['username']} | "
                    f"IP: {alert_entry['ip_address']} | "
                    f"Time: {alert_entry['timestamp']} | "
                    f"Device: {alert_entry['device']}"
                ),
                "alert": alert_entry,
            }
        ).encode("utf-8")

        req = urllib.request.Request(
            ALERT_WEBHOOK_URL,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=3) as resp:
                statuses.append(f"WEBHOOK_HTTP_{resp.status}")
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            statuses.append(f"WEBHOOK_FAILED({exc})")

    return "; ".join(statuses)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/evaluate", methods=["POST"])
def api_evaluate():
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    return jsonify(evaluate_password(password))


@app.route("/api/register", methods=["POST"])
def api_register():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    if not username or not password:
        return jsonify({"ok": False, "message": "Username and password are required."}), 400

    strength = evaluate_password(password)
    if strength["rating"] == "Weak":
        return jsonify(
            {
                "ok": False,
                "message": "Choose a stronger password (Moderate or Strong required).",
                "strength": strength,
            }
        ), 400

    created_at = get_utc_timestamp()
    password_hash = generate_password_hash(password)

    try:
        with get_db_connection() as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                (username, password_hash, created_at),
            )
            conn.commit()
    except sqlite3.IntegrityError:
        return jsonify({"ok": False, "message": "Username is already registered."}), 409

    return jsonify(
        {
            "ok": True,
            "message": f"Account registered for '{username}'.",
            "strength": strength,
        }
    ), 201


@app.route("/api/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    if not username or not password:
        return jsonify({"ok": False, "message": "Username and password are required."}), 400

    ip_address = get_client_ip()
    device_info = get_device_info()
    timestamp = get_utc_timestamp()

    allowed, retry_after = check_rate_limit(ip_address, username)
    if not allowed:
        with get_db_connection() as conn:
            user = conn.execute(
                "SELECT id FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            if user:
                rate_alert = {
                    "username": username,
                    "ip_address": ip_address,
                    "device": device_info,
                    "timestamp": timestamp,
                    "reason": f"Rate limit exceeded ({RATE_LIMIT_MAX_ATTEMPTS} attempts/{RATE_LIMIT_WINDOW_SECONDS}s)",
                }
                delivery_status = dispatch_alert(rate_alert)
                rate_alert["delivery_status"] = delivery_status
                conn.execute(
                    """
                    INSERT INTO honeypot_alerts (username, ip_address, device, timestamp, reason, delivery_status)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rate_alert["username"],
                        rate_alert["ip_address"],
                        rate_alert["device"],
                        rate_alert["timestamp"],
                        rate_alert["reason"],
                        rate_alert["delivery_status"],
                    ),
                )
                conn.commit()

        return jsonify(
            {
                "ok": False,
                "status": "RATE_LIMITED",
                "retry_after": retry_after,
                "message": f"Too many login attempts. Try again in {retry_after} seconds.",
            }
        ), 429

    with get_db_connection() as conn:
        user = conn.execute(
            "SELECT id, username, password_hash FROM users WHERE username = ?",
            (username,),
        ).fetchone()

    # Valid login path
    if user and check_password_hash(user["password_hash"], password):
        attempt_history.pop(f"{ip_address}:{username.lower()}", None)
        return jsonify(
            {
                "ok": True,
                "status": "LOGIN_GRANTED",
                "message": f"Account login granted for '{username}'.",
            }
        ), 200

    # Honeypot trap path: silently log and dispatch alert on invalid password for a registered user
    alert_triggered = None
    if user:
        alert_entry = {
            "username": username,
            "ip_address": ip_address,
            "device": device_info,
            "timestamp": timestamp,
            "reason": "Invalid password attempt on registered username",
        }
        delivery_status = dispatch_alert(alert_entry)
        alert_entry["delivery_status"] = delivery_status

        with get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO honeypot_alerts (username, ip_address, device, timestamp, reason, delivery_status)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    alert_entry["username"],
                    alert_entry["ip_address"],
                    alert_entry["device"],
                    alert_entry["timestamp"],
                    alert_entry["reason"],
                    alert_entry["delivery_status"],
                ),
            )
            conn.commit()
        alert_triggered = alert_entry

    return jsonify(
        {
            "ok": False,
            "status": "INVALID_CREDENTIALS",
            "message": "Invalid username or password.",
            "alert": alert_triggered,
        }
    ), 401


@app.route("/api/alerts", methods=["GET"])
def api_alerts():
    username = (request.args.get("username") or "").strip()
    with get_db_connection() as conn:
        if username:
            rows = conn.execute(
                """
                SELECT id, username, ip_address, device, timestamp, reason, delivery_status
                FROM honeypot_alerts
                WHERE username = ?
                ORDER BY id DESC
                """,
                (username,),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, username, ip_address, device, timestamp, reason, delivery_status
                FROM honeypot_alerts
                ORDER BY id DESC
                """
            ).fetchall()

    return jsonify({"alerts": [dict(row) for row in rows]})


if __name__ == "__main__":
    init_db()
    # host="0.0.0.0" allows access from both your laptop and your Android phone on the same Wi-Fi
    app.run(host="0.0.0.0", port=5000, debug=True)