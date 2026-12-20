
import os
from pathlib import Path
from cryptography.fernet import Fernet

BASE_DIR = Path(__file__).resolve().parent

# Store security keys outside the project folder
KEY_DIR = Path.home() / ".securevault_keys"
KEY_DIR.mkdir(parents=True, exist_ok=True)


def load_or_create_secret(filename, nbytes=32):
    path = KEY_DIR / filename
    old_path = BASE_DIR / filename

    if not path.exists():
        if old_path.exists():
            # Preserve the existing key
            path.write_bytes(old_path.read_bytes())
        else:
            path.write_bytes(os.urandom(nbytes))

    return path.read_bytes()


def load_or_create_fernet_key():
    path = KEY_DIR / "secret.key"
    old_path = BASE_DIR / "secret.key"

    if not path.exists():
        if old_path.exists():
            path.write_bytes(old_path.read_bytes())
        else:
            path.write_bytes(Fernet.generate_key())

    return path.read_bytes()


def load_or_create_aes_key():
    path = KEY_DIR / "aes_gcm.key"
    old_path = BASE_DIR / "aes_gcm.key"

    if not path.exists():
        if old_path.exists():
            path.write_bytes(old_path.read_bytes())
        else:
            path.write_bytes(os.urandom(32))

    return path.read_bytes()


class Config:

    SECRET_KEY = load_or_create_secret(
        "session_secret.key"
    ).hex()

    DATABASE = str(BASE_DIR / "securevault.db")

    # Existing Fernet encryption key
    ENCRYPTION_KEY = load_or_create_fernet_key()

    # Existing AES-256-GCM encryption key
    AES_GCM_KEY = load_or_create_aes_key()

    # Existing HMAC integrity key
    INTEGRITY_KEY = load_or_create_secret(
        "integrity.key", 32
    )

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"

    SESSION_COOKIE_SECURE = (
        os.environ.get("SECUREVAULT_HTTPS", "0") == "1"
    )

    PERMANENT_SESSION_LIFETIME = 1800
