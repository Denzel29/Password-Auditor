"""
Personal Password Auditor API

A small, reusable HTTP endpoint for the breach checks: HIBP Pwned Passwords,
XposedOrNot, and an optional recency-weighted account history lookup by
email. No password strength scoring lives here on purpose; that stays in
whichever app calls this one.

Security notes:
  - The password is only ever hashed in memory here, never written to disk
    or logged. Flask's default request logging is left at access-log level
    (method, path, status) and never includes the body.
  - API key auth is optional. If API_KEYS is unset, the endpoint is open to
    anyone who has the URL. Set API_KEYS (comma separated, one per project)
    whenever you're ready to lock it down.
  - Heroku terminates TLS at the router, so traffic between the caller and
    Heroku is HTTPS even though this process listens on plain HTTP locally.
"""

import os

from flask import Flask, jsonify, request
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

import core

app = Flask(__name__)

allowed_origins = os.environ.get("ALLOWED_ORIGINS", "*")
CORS(app, origins=[o.strip() for o in allowed_origins.split(",")])

limiter = Limiter(get_remote_address, app=app, default_limits=["60 per minute"])

API_KEYS = {k.strip() for k in os.environ.get("API_KEYS", "").split(",") if k.strip()}


def require_api_key():
    if not API_KEYS:
        # No keys configured: auth is off, the endpoint is open.
        return None
    supplied = request.headers.get("X-API-Key", "")
    if supplied not in API_KEYS:
        return jsonify({"error": "missing or invalid X-API-Key header"}), 401
    return None


@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.post("/v1/check-password")
@limiter.limit("20 per minute")
def check_password_route():
    auth_error = require_api_key()
    if auth_error:
        return auth_error

    body = request.get_json(silent=True) or {}
    password = body.get("password")
    email = body.get("email")

    if password is not None and not isinstance(password, str):
        return jsonify({"error": "'password' must be a string if provided"}), 400
    if email is not None and not isinstance(email, str):
        return jsonify({"error": "'email' must be a string if provided"}), 400
    if not password and not email:
        return jsonify({"error": "provide 'password', 'email', or both"}), 400

    try:
        result = core.check_credentials(password=password or None, email=email or None)
    except Exception:
        # Never echo internals (or the password) back to the caller.
        app.logger.exception("check_password_route failed")
        return jsonify({"error": "internal error while checking credentials"}), 500

    return jsonify(result)


@app.errorhandler(404)
def not_found(_e):
    return jsonify({"error": "not found"}), 404


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
