
from cryptography.fernet import Fernet
from config import Config
from security import encrypt_text, decrypt_text

# Test 1: New AES-256-GCM encryption
original_text = "This is my confidential loan information."

encrypted_text = encrypt_text(original_text)
decrypted_text = decrypt_text(encrypted_text)

print("AES-256-GCM Test:")

if encrypted_text.startswith("AESGCM:"):
    print("Encryption format: PASSED")
else:
    print("Encryption format: FAILED")

if decrypted_text == original_text:
    print("Encryption and decryption: PASSED")
else:
    print("Encryption and decryption: FAILED")


# Test 2: Old Fernet data compatibility
old_text = "Old encrypted information."

old_encrypted = Fernet(Config.ENCRYPTION_KEY).encrypt(
    old_text.encode("utf-8")
).decode("ascii")

old_decrypted = decrypt_text(old_encrypted)

print("\nLegacy Fernet Test:")

if old_decrypted == old_text:
    print("Old data decryption: PASSED")
else:
    print("Old data decryption: FAILED")
