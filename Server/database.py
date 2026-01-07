import sqlite3
import time
import json
import logging
import os

CURR_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(CURR_DIR, "config.json")
with open(CONFIG_PATH) as f:
    CONFIG = json.load(f)

DB_PATH = "users.db"
ATTEMPT_LOG = "data/attempts.log"
GROUP_SEED = CONFIG.get("group_seed")

logging.basicConfig(
    filename=ATTEMPT_LOG,
    level=logging.INFO,
    format="%(message)s"
)


def get_conn():
    return sqlite3.connect(DB_PATH)


def init_db():
    conn = get_conn()
    c = conn.cursor()

    c.execute("""
    CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY,
        password_hash TEXT NOT NULL,
        hash_mode TEXT NOT NULL,
        totp_secret TEXT
    );
    """)

    c.execute("""
    CREATE TABLE IF NOT EXISTS attempts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp REAL,
        group_seed TEXT,
        username TEXT,
        hash_mode TEXT,
        protection_flags TEXT,
        result TEXT,
        latency_ms REAL
    );
    """)

    conn.commit()
    conn.close()


# User handling
def create_user(username, password_hash, hash_mode, totp_secret=None):
    conn = get_conn()
    c = conn.cursor()

    c.execute("""
    INSERT INTO users (username, password_hash, hash_mode, totp_secret)
    VALUES (?, ?, ?, ?)
    """, (username, password_hash, hash_mode, totp_secret))

    conn.commit()
    conn.close()


def get_user(username):
    conn = get_conn()
    c = conn.cursor()

    row = c.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()

    if not row:
        return None

    return {
        "username": row[0],
        "password_hash": row[1],
        "hash_mode": row[2],
        "totp_secret": row[3]
    }


# Logging authentication attempts
def log_attempt(username, result, latency_ms, hash_mode="-", protection_flags=""):
    timestamp = time.time()

    # Write into database
    conn = get_conn()
    c = conn.cursor()

    c.execute("""
    INSERT INTO attempts (timestamp, group_seed, username, hash_mode, protection_flags, result, latency_ms)
    VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (timestamp, GROUP_SEED, username, hash_mode, protection_flags, result, latency_ms))

    conn.commit()
    conn.close()

    # Write into attempts.log
    log_entry = {
        "timestamp": timestamp,
        "group_seed": GROUP_SEED,
        "username": username,
        "hash_mode": hash_mode,
        "result": result,
        "latency_ms": latency_ms,
        "protection_flags": protection_flags
    }

    logging.info(json.dumps(log_entry))
