
import hashlib
import hmac
import json
import os
import base64
import pyotp

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from werkzeug.security import generate_password_hash, check_password_hash

from config import Config


# =====================================
# ENCRYPTION SETUP
# =====================================

_old_cipher = Fernet(Config.ENCRYPTION_KEY)
_aes_cipher = AESGCM(Config.AES_GCM_KEY)


# =====================================
# PASSWORD SECURITY
# =====================================

def hash_password(password):
    return generate_password_hash(password, method="scrypt")


def verify_password(password, password_hash):
    return check_password_hash(password_hash, password)


# =====================================
# DATA ENCRYPTION
# =====================================

def encrypt_text(value):

    nonce = os.urandom(12)

    encrypted_data = _aes_cipher.encrypt(
        nonce,
        value.encode("utf-8"),
        None
    )

    combined = nonce + encrypted_data

    encoded = base64.urlsafe_b64encode(
        combined
    ).decode("ascii")

    return "AESGCM:" + encoded


def decrypt_text(value):

    if value.startswith("AESGCM:"):

        encoded = value[len("AESGCM:"):]

        combined = base64.urlsafe_b64decode(encoded)

        nonce = combined[:12]
        encrypted_data = combined[12:]

        decrypted_data = _aes_cipher.decrypt(
            nonce,
            encrypted_data,
            None
        )

        return decrypted_data.decode("utf-8")

    return _old_cipher.decrypt(
        value.encode("ascii")
    ).decode("utf-8")


# =====================================
# MFA SECRET ENCRYPTION
# =====================================

def encrypt_mfa_secret(secret):

    if not secret:
        return secret

    if secret.startswith("AESGCM:"):
        return secret

    return encrypt_text(secret)


def decrypt_mfa_secret(secret):

    if not secret:
        return secret

    if secret.startswith("AESGCM:"):
        return decrypt_text(secret)

    # Supports existing plaintext MFA secrets
    # until the database migration encrypts them.
    return secret


# =====================================
# DATA INTEGRITY (HMAC)
# =====================================

def sign_record(record):

    message = json.dumps(
        record,
        sort_keys=True,
        separators=(",", ":")
    ).encode()

    return hmac.new(
        Config.INTEGRITY_KEY,
        message,
        hashlib.sha256
    ).hexdigest()


def verify_signature(record, signature):

    return hmac.compare_digest(
        sign_record(record),
        signature or ""
    )


# =====================================
# MULTI-FACTOR AUTHENTICATION
# =====================================

def generate_mfa_secret():

    return pyotp.random_base32()


def get_mfa_provisioning_uri(secret, username):

    return pyotp.TOTP(secret).provisioning_uri(
        name=username,
        issuer_name="SecureVault Micro-Finance"
    )


def verify_mfa_code(secret, code):

    return bool(
        secret
        and code
        and code.isdigit()
        and len(code) == 6
        and pyotp.TOTP(secret).verify(
            code,
            valid_window=1
        )
    )
