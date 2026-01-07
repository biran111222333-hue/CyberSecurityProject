import os
import time
import json
import sqlite3
import pyotp
from database import log_attempt

# Load config
CURR_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(CURR_DIR, "config.json")
with open(CONFIG_PATH) as f:
    CONFIG = json.load(f)

DB_PATH = "users.db"
CAPTCHA_TOKENS = {}  # username -> token


def get_db():
    return sqlite3.connect(DB_PATH)


# Returns True if the user exceeded the allowed number of login attempts within the configured time window.
def rate_limit_check(username):
    window = CONFIG["protections"]["rate_limit"]["window_seconds"]
    max_attempts = CONFIG["protections"]["rate_limit"]["max_attempts"]

    since = time.time() - window

    db = get_db()
    cur = db.cursor()

    cur.execute("""
        SELECT COUNT(*) FROM attempts
        WHERE username = ? AND timestamp > ?
    """, (username, since))

    attempts = cur.fetchone()[0]
    db.close()

    return attempts >= max_attempts


# Account Lockout - Returns True if the account is currently locked due to too many failed login attempts.
def lockout_check(username):
    threshold = CONFIG["protections"]["lockout"]["threshold"]

    db = get_db()
    cur = db.cursor()

    cur.execute("""
        SELECT COUNT(*) FROM attempts
        WHERE username = ? AND result = 'fail'
    """, (username,))

    fail_count = cur.fetchone()[0]
    db.close()

    return fail_count >= threshold


# CAPTCHA with Token support
def captcha_check(username, token=None):
    cfg = CONFIG["protections"]["captcha"]
    threshold = cfg["fail_threshold"]

    db = get_db()
    cur = db.cursor()
    cur.execute("""
        SELECT COUNT(*) FROM attempts
        WHERE username = ? AND result = 'fail'
    """, (username,))
    fail_count = cur.fetchone()[0]
    db.close()

    # If the token is valid pass CAPTCHA
    if token and CAPTCHA_TOKENS.get(username) == token:
        CAPTCHA_TOKENS.pop(username)
        return False

    return fail_count >= threshold


def generate_captcha_token(username):
    token = os.urandom(8).hex()
    CAPTCHA_TOKENS[username] = token
    return token


# TOTP with Clock Drift support
def totp_check(username, code, clock_drift_seconds=0):
    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT totp_secret FROM users WHERE username=?", (username,))
    row = cur.fetchone()
    db.close()

    if not row or not row[0]:
        return False

    interval = CONFIG["protections"]["totp"]["time_step"]
    max_drift = CONFIG["protections"]["totp"]["max_drift_steps"]
    totp = pyotp.TOTP(row[0], interval=interval)
    window = int(clock_drift_seconds / interval)
    safe_window = min(window, max_drift)
    valid = totp.verify(code, valid_window=safe_window)
    log_attempt(username, "totp_check", latency_ms=0,
                protection_flags=f"clock_drift={clock_drift_seconds}, window={safe_window}, valid={valid}")
    return valid
