import hashlib
import hmac
import os
import secrets
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from flask import Flask, abort, jsonify, redirect, render_template, request, session, url_for
from supabase import create_client


API_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(API_DIR)
TEMPLATE_DIR = os.path.join(API_DIR, "templates")
STATIC_DIR = os.path.join(API_DIR, "static")

if not os.path.isdir(TEMPLATE_DIR):
    TEMPLATE_DIR = os.path.join(BASE_DIR, "templates")

if not os.path.isdir(STATIC_DIR):
    STATIC_DIR = os.path.join(BASE_DIR, "static")

MESSAGE_MAX_LENGTH = 1000
LOGIN_WINDOW_SECONDS = 300
MAX_LOGIN_ATTEMPTS = 5


app = Flask(
    __name__,
    template_folder=TEMPLATE_DIR,
    static_folder=STATIC_DIR,
)

SECRET_KEY = os.environ.get("SECRET_KEY")
IS_PRODUCTION = os.environ.get("VERCEL_ENV") == "production"

if not SECRET_KEY:
    if IS_PRODUCTION:
        raise RuntimeError("SECRET_KEY is required in production")
    SECRET_KEY = secrets.token_urlsafe(32)
    print(
        "WARNING: SECRET_KEY is not set. Using a generated development key; "
        "sessions will reset when the process restarts."
    )

app.config.update(
    SECRET_KEY=SECRET_KEY,
    MAX_CONTENT_LENGTH=16 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=IS_PRODUCTION,
)

SUPABASE_URL = os.environ.get("SUPABASE_URL")
SUPABASE_KEY = os.environ.get("SUPABASE_KEY")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD") or SECRET_KEY

supabase = None
if SUPABASE_URL and SUPABASE_KEY:
    try:
        supabase = create_client(SUPABASE_URL, SUPABASE_KEY)
    except Exception:
        app.logger.exception("Supabase initialization failed")
else:
    app.logger.warning("Supabase environment variables are missing")


def get_csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


app.jinja_env.globals["csrf_token"] = get_csrf_token


def inbox_timestamp(value):
    if not value:
        return ""
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError):
        return str(value)

    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return timestamp.astimezone(ZoneInfo("Asia/Manila")).strftime("%b %d, %Y · %I:%M %p")


app.jinja_env.filters["inbox_timestamp"] = inbox_timestamp


def validate_csrf():
    form_token = request.form.get("csrf_token", "")
    session_token = session.get("_csrf_token", "")
    if not form_token or not session_token or not hmac.compare_digest(form_token, session_token):
        abort(400, description="Invalid CSRF token")


def get_login_client_key():
    if os.environ.get("VERCEL") == "1":
        client_ip = request.headers.get("x-forwarded-for", "").split(",", 1)[0].strip()
    else:
        client_ip = request.remote_addr or ""

    if not client_ip:
        raise RuntimeError("Unable to determine client address for login rate limiting")

    return hmac.new(
        SECRET_KEY.encode("utf-8"),
        client_ip.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def is_login_blocked(client_key):
    response = supabase.rpc(
        "is_admin_login_blocked",
        {
            "p_client_key": client_key,
            "p_max_attempts": MAX_LOGIN_ATTEMPTS,
            "p_window_seconds": LOGIN_WINDOW_SECONDS,
        },
    ).execute()
    if not isinstance(response.data, bool):
        raise RuntimeError("Unexpected response from login rate-limit service")
    return response.data


def record_failed_login(client_key):
    response = supabase.rpc(
        "record_admin_login_failure",
        {
            "p_client_key": client_key,
            "p_max_attempts": MAX_LOGIN_ATTEMPTS,
            "p_window_seconds": LOGIN_WINDOW_SECONDS,
        },
    ).execute()
    if not isinstance(response.data, bool):
        raise RuntimeError("Unexpected response from login rate-limit service")
    return response.data


def clear_failed_logins(client_key):
    supabase.rpc(
        "clear_admin_login_attempts",
        {"p_client_key": client_key},
    ).execute()


@app.errorhandler(400)
def handle_bad_request(error):
    if request.path == "/send":
        return jsonify({"status": "error", "message": "Invalid request."}), 400
    return render_template("login.html", error=error.description), 400


@app.errorhandler(413)
def handle_large_payload(_error):
    return jsonify({"status": "error", "message": "Haba masyado. Paki Iklian Please. Send kanalang ulit pagka tapos nito"}), 413


@app.route("/")
def home():
    return render_template("index.html", message_max_length=MESSAGE_MAX_LENGTH)


@app.route("/send", methods=["POST"])
def send_message():
    validate_csrf()

    if supabase is None:
        app.logger.error("Message submission attempted without database configuration")
        return jsonify({"status": "error", "message": "Service is unavailable right now."}), 503

    message_content = (request.form.get("message") or "").strip()
    if not message_content:
        return jsonify({"status": "error", "message": "Oh? Ba't walang laman? 'di to mas-send kung walang laman."}), 400

    if len(message_content) > MESSAGE_MAX_LENGTH:
        return jsonify(
            {
                "status": "error",
                "message": f"Message must be {MESSAGE_MAX_LENGTH} characters or fewer. Send kanalang uli pagka tapos nito.",
            }
        ), 400

    try:
        supabase.table("anonymous_messages").insert({"content": message_content}).execute()
        return jsonify({"status": "success"}), 200
    except Exception:
        app.logger.exception("Failed to store anonymous message")
        return jsonify({"status": "error", "message": "Could not send message right now."}), 500


@app.route("/view-messages-99", methods=["GET"])
def view_messages():
    if not session.get("admin_logged_in"):
        error = None
        if supabase is None:
            return render_template(
                "login.html",
                error="Admin login is temporarily unavailable.",
            ), 503
        try:
            if is_login_blocked(get_login_client_key()):
                error = "Too many failed attempts. Wait ka few minutes tapos try mo ulit."
        except Exception:
            app.logger.exception("Failed to check admin login rate limit")
            return render_template(
                "login.html",
                error="Admin login is temporarily unavailable.",
            ), 503
        return render_template("login.html", error=error)

    if supabase is None:
        app.logger.error("Admin view attempted without database configuration")
        return render_template("admin.html", messages=[], unread_count=0, error="Database is not configured.")

    try:
        response = (
            supabase.table("anonymous_messages")
            .select("*")
            .order("created_at", desc=True)
            .execute()
        )
        messages = response.data or []
        unread_count = sum(not message.get("is_read", False) for message in messages)
        error = "Could not mark message as read." if request.args.get("mark_read") == "failed" else None
        return render_template("admin.html", messages=messages, unread_count=unread_count, error=error)
    except Exception:
        app.logger.exception("Failed to load anonymous messages")
        return render_template("admin.html", messages=[], unread_count=0, error="Could not load messages right now."), 500


@app.route("/admin-mark-read", methods=["POST"])
def mark_message_read():
    validate_csrf()
    if not session.get("admin_logged_in"):
        abort(403)
    if supabase is None:
        return redirect(url_for("view_messages", mark_read="failed"))

    message_id = (request.form.get("message_id") or "").strip()
    if not message_id:
        abort(400, description="Missing message ID")

    try:
        supabase.table("anonymous_messages").update({"is_read": True}).eq("message_id", message_id).execute()
        return redirect(url_for("view_messages"))
    except Exception:
        app.logger.exception("Failed to mark anonymous message as read")
        return redirect(url_for("view_messages", mark_read="failed"))


@app.route("/admin-login", methods=["POST"])
def admin_login():
    validate_csrf()

    if supabase is None:
        app.logger.error("Admin login attempted without database configuration")
        return render_template(
            "login.html",
            error="Admin login is temporarily unavailable.",
        ), 503

    if not ADMIN_PASSWORD:
        app.logger.error("Admin login attempted without ADMIN_PASSWORD or SECRET_KEY configured")
        return render_template(
            "login.html",
            error="Admin access is not configured. Set ADMIN_PASSWORD in Vercel.",
        ), 503

    try:
        client_key = get_login_client_key()
        login_blocked = is_login_blocked(client_key)
    except Exception:
        app.logger.exception("Failed to check admin login rate limit")
        return render_template(
            "login.html",
            error="Admin login is temporarily unavailable.",
        ), 503

    if login_blocked:
        return render_template(
            "login.html",
            error="Too many failed attempts. Please wait a few minutes and try again.",
        ), 429

    password = request.form.get("password", "")
    if hmac.compare_digest(password, ADMIN_PASSWORD):
        try:
            clear_failed_logins(client_key)
        except Exception:
            app.logger.exception("Failed to clear admin login rate limit")
            return render_template(
                "login.html",
                error="Admin login is temporarily unavailable.",
            ), 503

        session.clear()
        session["_csrf_token"] = secrets.token_urlsafe(32)
        session["admin_logged_in"] = True
        return redirect(url_for("view_messages"))

    try:
        attempt_allowed = record_failed_login(client_key)
    except Exception:
        app.logger.exception("Failed to record admin login failure")
        return render_template(
            "login.html",
            error="Admin login is temporarily unavailable.",
        ), 503

    if not attempt_allowed:
        return render_template(
            "login.html",
            error="Too many failed attempts. Please wait a few minutes and try again.",
        ), 429

    return render_template("login.html", error="Incorrect password."), 401


@app.route("/admin-logout", methods=["POST"])
def admin_logout():
    validate_csrf()
    session.clear()
    session["_csrf_token"] = secrets.token_urlsafe(32)
    return redirect(url_for("view_messages"))


if __name__ == "__main__":
    app.run()
