
import sqlite3

from config import Config
from security import decrypt_text, verify_signature


def loan_payload(row):
    return {
        "id": row["id"],
        "user_id": row["user_id"],
        "customer_name_enc": row["customer_name_enc"],
        "amount": row["amount"],
        "purpose_enc": row["purpose_enc"],
        "status": row["status"]
    }


db = sqlite3.connect(Config.DATABASE)
db.row_factory = sqlite3.Row

try:
    loans = db.execute("SELECT * FROM loans").fetchall()

    print("Total loan records:", len(loans))

    for row in loans:
        print("\nLoan ID:", row["id"])

        aes_ok = (
            row["customer_name_enc"].startswith("AESGCM:")
            and row["purpose_enc"].startswith("AESGCM:")
        )

        print("AES-256-GCM:", "PASSED" if aes_ok else "FAILED")

        try:
            decrypt_text(row["customer_name_enc"])
            decrypt_text(row["purpose_enc"])
            print("Decryption: PASSED")
        except Exception:
            print("Decryption: FAILED")

        hmac_ok = verify_signature(
            loan_payload(row),
            row["integrity_signature"]
        )

        print("HMAC integrity:", "VALID" if hmac_ok else "INVALID")

finally:
    db.close()
