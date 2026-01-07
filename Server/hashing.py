import hashlib
import bcrypt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
import os
import json
from dotenv import load_dotenv

load_dotenv()
PEPPER = os.getenv("PEPPER")
CURR_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(CURR_DIR, "config.json")
with open(CONFIG_PATH) as f:
    CONFIG = json.load(f)

ph = PasswordHasher(
    time_cost=1,
    memory_cost=65536,
    parallelism=1
)


def get_pepper():
    if CONFIG["protections"]["pepper"]["enabled"]:
        return PEPPER.encode()
    return b""


def hash_sha256(password):
    salt = os.urandom(16)
    pepper = get_pepper()
    digest = hashlib.sha256(password.encode() + salt + pepper).hexdigest()
    return f"{salt.hex()}${digest}"


def verify_sha256(password, stored):
    salt_hex, digest = stored.split("$")
    salt = bytes.fromhex(salt_hex)
    pepper = get_pepper()
    check = hashlib.sha256(password.encode() + salt + pepper).hexdigest()
    return check == digest


def hash_bcrypt(password):
    salt = bcrypt.gensalt(rounds=12)
    pepper = get_pepper()
    return bcrypt.hashpw(password.encode() + pepper, salt).decode()


def verify_bcrypt(password, stored):
    pepper = get_pepper()
    return bcrypt.checkpw(password.encode() + pepper, stored.encode())


def hash_argon2(password):
    pepper = get_pepper().decode()
    return ph.hash(password + pepper)


def verify_argon2(password, stored):
    pepper = get_pepper().decode()
    try:
        ph.verify(stored, password + pepper)
        return True
    except VerifyMismatchError:
        return False


def hash_password(password, mode):
    if mode == "sha256":
        return hash_sha256(password)
    if mode == "bcrypt":
        return hash_bcrypt(password)
    if mode == "argon2":
        return hash_argon2(password)


def verify_password(password, stored, mode):
    if mode == "sha256":
        return verify_sha256(password, stored)
    if mode == "bcrypt":
        return verify_bcrypt(password, stored)
    if mode == "argon2":
        return verify_argon2(password, stored)
