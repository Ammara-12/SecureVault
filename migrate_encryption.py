
import sqlite3

from config import Config
from security import (
    encrypt_text,
    decrypt_text,
    sign_record,
    verify_signature
)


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
    db.execute("BEGIN")

    loans = db.execute("SELECT * FROM loans").fetchall()

    migrated = 0
    already_encrypted = 0

    for row in loans:

        # First verify the existing HMAC signature.
        if not verify_signature(
            loan_payload(row),
            row["integrity_signature"]
        ):
            raise ValueError(
                f"Loan ID {row['id']} has an invalid signature. "
                "Migration stopped."
            )

        # Decrypt existing information.
        customer_name = decrypt_text(row["customer_name_enc"])
        purpose = decrypt_text(row["purpose_enc"])

        # Encrypt only fields that are not already AES-GCM.
        if (
            row["customer_name_enc"].startswith("AESGCM:")
            and row["purpose_enc"].startswith("AESGCM:")
        ):
            already_encrypted += 1
            continue

        name_enc = (
            row["customer_name_enc"]
            if row["customer_name_enc"].startswith("AESGCM:")
            else encrypt_text(customer_name)
        )

        purpose_enc = (
            row["purpose_enc"]
            if row["purpose_enc"].startswith("AESGCM:")
            else encrypt_text(purpose)
        )

        updated_payload = loan_payload(row)
        updated_payload["customer_name_enc"] = name_enc
        updated_payload["purpose_enc"] = purpose_enc

        new_signature = sign_record(updated_payload)

        db.execute(
            """
            UPDATE loans
            SET customer_name_enc = ?,
                purpose_enc = ?,
                integrity_signature = ?
            WHERE id = ?
            """,
            (name_enc, purpose_enc, new_signature, row["id"])
        )

        migrated += 1

    db.commit()

    print("Migration completed successfully!")
    print("Records migrated:", migrated)
    print("Already AES-GCM encrypted:", already_encrypted)

except Exception as error:
    db.rollback()
    print("Migration failed:", error)
    print("All changes have been rolled back.")

finally:
    db.close()
