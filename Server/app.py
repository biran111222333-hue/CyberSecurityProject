import os

from flask import Flask, request, jsonify
from database import init_db, get_user, create_user, log_attempt
from hashing import hash_password, verify_password
from protections import rate_limit_check, lockout_check, captcha_check, totp_check, generate_captcha_token
import json
import time

app = Flask(__name__)

# Load config
CURR_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(CURR_DIR, "config.json")
with open(CONFIG_PATH) as f:
    CONFIG = json.load(f)


@app.route("/register", methods=["POST"])
def register():
    data = request.json
    username = data["username"]
    password = data["password"]
    hash_mode = CONFIG["hash_mode"]
    totp = data.get("totp_secret")

    hashed = hash_password(password, hash_mode)
    create_user(username, hashed, hash_mode, totp)
    return jsonify({"status": "ok"})


@app.route("/login", methods=["POST"])
def login():
    start = time.time()

    data = request.json
    username = data["username"]
    password = data["password"]
    token = data.get("token")

    user = get_user(username)
    if not user:
        latency = (time.time() - start) * 1000
        log_attempt(username, "fail", latency, CONFIG["hash_mode"], "no_user")
        return jsonify({"status": "fail"}), 401

    # Protections
    protection_flags = []
    if CONFIG.get("protections").get("pepper").get("enabled"):
        protection_flags.append("pepper")

    if CONFIG.get("protections").get("rate_limit").get("enabled"):
        protection_flags.append("rate_limited")
        if rate_limit_check(username):
            latency = (time.time() - start) * 1000
            log_attempt(username, "suspended", latency, CONFIG["hash_mode"], ",".join(protection_flags))
            return jsonify({"error": "rate_limited"}), 429

    if CONFIG.get("protections").get("lockout").get("enabled"):
        protection_flags.append("lockout")
        if lockout_check(username):
            latency = (time.time() - start) * 1000
            log_attempt(username, "lock", latency, CONFIG["hash_mode"], ",".join(protection_flags))
            return jsonify({"error": "locked"}), 403

    if CONFIG.get("protections").get("captcha").get("enabled"):
        protection_flags.append("captcha")
        if captcha_check(username, token):
            latency = (time.time() - start) * 1000
            log_attempt(username, "captcha_required", latency, CONFIG["hash_mode"], ",".join(protection_flags))
            return jsonify({"captcha_required": True}), 403

    # Verify password
    ok = verify_password(password, user["password_hash"], user["hash_mode"])

    if CONFIG.get("protections").get("totp").get("enabled"):
        if ok and user.get("totp_secret"):
            protection_flags.append("totp")
            latency = (time.time() - start) * 1000
            log_attempt(username, "correct_password_totp_required", latency, CONFIG["hash_mode"], ",".join(protection_flags))
            return jsonify({"TOTP_required": True}), 403

    latency = (time.time() - start) * 1000
    log_attempt(username, "success" if ok else "fail", latency, CONFIG["hash_mode"], ",".join(protection_flags))

    if ok:
        return jsonify({"status": "ok"})
    else:
        return jsonify({"status": "fail"}), 401


@app.route("/login_totp", methods=["POST"])
def login_totp():
    data = request.json
    username = data["username"]
    totp = data["totp"]

    if totp_check(username, totp):
        return jsonify({"status": "ok"})
    return jsonify({"status": "fail"}), 401


@app.route("/admin/get_captcha_token/<group_seed>", methods=["POST"])
def get_captcha_token_route(group_seed):
    if CONFIG["group_seed"] != group_seed:
        return jsonify({"status": "fail"}), 401
    data = request.json
    username = data["username"]
    token = generate_captcha_token(username)
    return jsonify({"captcha_token": token})


if __name__ == "__main__":
    try:
        init_db()
        app.run()
    except Exception as e:
        input(f"Error has occurred {e}")
