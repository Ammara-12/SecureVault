
import sqlite3

from flask import current_app, g

from security import (
    encrypt_text,
    decrypt_text,
    encrypt_mfa_secret,
    decrypt_mfa_secret,
    sign_record,
    verify_signature
)


# =====================================
# DATABASE CONNECTION
# =====================================

def get_db():

    if "db" not in g:

        g.db = sqlite3.connect(
            current_app.config["DATABASE"]
        )

        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")

    return g.db


def close_db(_error=None):

    db = g.pop("db", None)

    if db is not None:
        db.close()


# =====================================
# DATABASE INITIALIZATION
# =====================================

def init_db():

    db = get_db()

    db.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK(
            role IN ('customer','loan_officer','auditor','admin')
        ),
        mfa_secret TEXT,
        mfa_enabled INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS loans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id),
        customer_name_enc TEXT NOT NULL,
        amount REAL NOT NULL DEFAULT 0,
        purpose_enc TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'Pending'
            CHECK(status IN ('Pending','Approved','Rejected')),
        integrity_signature TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        amount_enc TEXT
    );

    CREATE TABLE IF NOT EXISTS security_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        username TEXT NOT NULL,
        action TEXT NOT NULL,
        details TEXT,
        ip_address TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        previous_hash TEXT,
        entry_hash TEXT
    );
    """)

    migrate_user_roles(db)
    migrate_mfa_secrets(db)
    migrate_loan_amounts(db)
    migrate_security_logs(db)

    db.commit()

    current_app.teardown_appcontext(close_db)


# =====================================
# ROLE MIGRATION
# =====================================

def migrate_user_roles(db):

    table_info = db.execute(
        "SELECT sql FROM sqlite_master "
        "WHERE type='table' AND name='users'"
    ).fetchone()

    table_sql = table_info["sql"]

    required_roles = (
        "'customer'",
        "'loan_officer'",
        "'auditor'",
        "'admin'"
    )

    if all(role in table_sql for role in required_roles):
        return

    db.commit()
    db.execute("PRAGMA foreign_keys = OFF")

    try:

        db.execute("BEGIN")

        db.execute("""
        CREATE TABLE users_new (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(
                role IN (
                    'customer',
                    'loan_officer',
                    'auditor',
                    'admin'
                )
            ),
            mfa_secret TEXT,
            mfa_enabled INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """)

        db.execute("""
        INSERT INTO users_new (
            id, username, password_hash, role,
            mfa_secret, mfa_enabled, created_at
        )
        SELECT
            id, username, password_hash,
            CASE WHEN role = 'staff'
                 THEN 'loan_officer'
                 ELSE role END,
            mfa_secret, mfa_enabled, created_at
        FROM users
        """)

        db.execute("DROP TABLE users")

        db.execute(
            "ALTER TABLE users_new RENAME TO users"
        )

        db.commit()

        print("User roles migrated successfully.")

    except Exception:

        db.rollback()
        raise

    finally:

        db.execute("PRAGMA foreign_keys = ON")


# =====================================
# MFA SECRET MIGRATION
# =====================================

def migrate_mfa_secrets(db):

    users = db.execute(
        """
        SELECT id, mfa_secret
        FROM users
        WHERE mfa_secret IS NOT NULL
          AND mfa_secret != ''
        """
    ).fetchall()

    migrated_count = 0

    for user in users:

        secret = user["mfa_secret"]

        if not secret.startswith("AESGCM:"):

            encrypted_secret = encrypt_mfa_secret(secret)

            db.execute(
                """
                UPDATE users
                SET mfa_secret = ?
                WHERE id = ?
                """,
                (encrypted_secret, user["id"])
            )

            migrated_count += 1

    if migrated_count:
        print(
            f"Encrypted {migrated_count} existing MFA secret(s)."
        )


# =====================================
# LOAN AMOUNT ENCRYPTION MIGRATION
# =====================================

def migrate_loan_amounts(db):
    """
    Encrypt existing loan amounts and remove their
    readable values from the legacy amount column.
    """

    columns = {
        row["name"]
        for row in db.execute(
            "PRAGMA table_info(loans)"
        ).fetchall()
    }

    if "amount_enc" not in columns:

        db.execute(
            "ALTER TABLE loans ADD COLUMN amount_enc TEXT"
        )

    rows = db.execute(
        """
        SELECT *
        FROM loans
        WHERE amount_enc IS NULL OR amount_enc = ''
        ORDER BY id ASC
        """
    ).fetchall()

    if not rows:
        return

    print("Encrypting existing loan amounts.")

    for row in rows:

        encrypted_amount = encrypt_text(
            str(row["amount"])
        )

        db.execute(
            """
            UPDATE loans
            SET amount_enc = ?,
                amount = 0
            WHERE id = ?
            """,
            (encrypted_amount, row["id"])
        )

    # Recalculate signatures using the new encrypted payload.
    all_loans = db.execute(
        "SELECT * FROM loans ORDER BY id ASC"
    ).fetchall()

    for row in all_loans:

        signature = sign_record(
            _loan_payload(row)
        )

        db.execute(
            """
            UPDATE loans
            SET integrity_signature = ?
            WHERE id = ?
            """,
            (signature, row["id"])
        )

    print(
        f"Encrypted and protected {len(rows)} loan amount(s)."
    )


# =====================================
# SECURITY LOG HASH CHAIN
# =====================================

def migrate_security_logs(db):

    columns = {
        row["name"]
        for row in db.execute(
            "PRAGMA table_info(security_logs)"
        ).fetchall()
    }

    if "previous_hash" not in columns:

        db.execute(
            "ALTER TABLE security_logs ADD COLUMN previous_hash TEXT"
        )

    if "entry_hash" not in columns:

        db.execute(
            "ALTER TABLE security_logs ADD COLUMN entry_hash TEXT"
        )

    missing = db.execute(
        """
        SELECT COUNT(*) AS total
        FROM security_logs
        WHERE previous_hash IS NULL
           OR entry_hash IS NULL
           OR entry_hash = ''
        """
    ).fetchone()["total"]

    if not missing:
        return

    print("Creating integrity hashes for existing security logs.")

    rows = db.execute(
        """
        SELECT *
        FROM security_logs
        ORDER BY id ASC
        """
    ).fetchall()

    previous_hash = "GENESIS"

    for row in rows:

        payload = _security_log_payload(
            row,
            previous_hash
        )

        entry_hash = sign_record(payload)

        db.execute(
            """
            UPDATE security_logs
            SET previous_hash = ?,
                entry_hash = ?
            WHERE id = ?
            """,
            (
                previous_hash,
                entry_hash,
                row["id"]
            )
        )

        previous_hash = entry_hash


def _security_log_payload(row, previous_hash):

    return {
        "id": row["id"],
        "user_id": row["user_id"],
        "username": row["username"],
        "action": row["action"],
        "details": row["details"],
        "ip_address": row["ip_address"],
        "created_at": row["created_at"],
        "previous_hash": previous_hash
    }


def verify_security_log_chain():

    rows = get_db().execute(
        """
        SELECT *
        FROM security_logs
        ORDER BY id ASC
        """
    ).fetchall()

    expected_previous_hash = "GENESIS"
    checked_count = 0

    for row in rows:

        if row["previous_hash"] != expected_previous_hash:

            return {
                "valid": False,
                "checked": checked_count,
                "invalid_id": row["id"],
                "message": "Previous log hash does not match."
            }

        payload = _security_log_payload(
            row,
            expected_previous_hash
        )

        if not verify_signature(
            payload,
            row["entry_hash"]
        ):

            return {
                "valid": False,
                "checked": checked_count,
                "invalid_id": row["id"],
                "message": "Security log entry was modified."
            }

        expected_previous_hash = row["entry_hash"]
        checked_count += 1

    return {
        "valid": True,
        "checked": checked_count,
        "invalid_id": None,
        "message": "All security log entries passed verification."
    }


# =====================================
# SECURITY ACTIVITY LOGGING
# =====================================

def log_security_event(
    user_id,
    username,
    action,
    details="",
    ip_address=None
):

    db = get_db()

    last_row = db.execute(
        """
        SELECT entry_hash
        FROM security_logs
        ORDER BY id DESC
        LIMIT 1
        """
    ).fetchone()

    if last_row and last_row["entry_hash"]:
        previous_hash = last_row["entry_hash"]
    else:
        previous_hash = "GENESIS"

    cursor = db.execute(
        """
        INSERT INTO security_logs (
            user_id,
            username,
            action,
            details,
            ip_address,
            previous_hash,
            entry_hash
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user_id,
            username,
            action,
            details,
            ip_address,
            previous_hash,
            ""
        )
    )

    log_id = cursor.lastrowid

    row = db.execute(
        """
        SELECT *
        FROM security_logs
        WHERE id = ?
        """,
        (log_id,)
    ).fetchone()

    payload = _security_log_payload(
        row,
        previous_hash
    )

    entry_hash = sign_record(payload)

    db.execute(
        """
        UPDATE security_logs
        SET entry_hash = ?
        WHERE id = ?
        """,
        (entry_hash, log_id)
    )

    db.commit()


def get_security_logs():

    rows = get_db().execute(
        """
        SELECT *
        FROM security_logs
        ORDER BY id DESC
        """
    ).fetchall()

    return [dict(row) for row in rows]


# =====================================
# USER MANAGEMENT
# =====================================

def create_user(username, password_hash, role):

    allowed_roles = (
        "customer",
        "loan_officer",
        "auditor",
        "admin"
    )

    if role not in allowed_roles:
        raise ValueError("Invalid user role.")

    db = get_db()

    try:

        db.execute(
            """
            INSERT INTO users (
                username,
                password_hash,
                role
            )
            VALUES (?, ?, ?)
            """,
            (username, password_hash, role)
        )

        db.commit()

    except sqlite3.IntegrityError:

        raise ValueError(
            "That username is already registered."
        )


def _decorate_user(row):

    if row is None:
        return None

    user = dict(row)

    user["mfa_secret"] = decrypt_mfa_secret(
        user["mfa_secret"]
    )

    return user


def get_user_by_username(username):

    row = get_db().execute(
        "SELECT * FROM users WHERE username = ?",
        (username,)
    ).fetchone()

    return _decorate_user(row)


def get_user_by_id(user_id):

    row = get_db().execute(
        "SELECT * FROM users WHERE id = ?",
        (user_id,)
    ).fetchone()

    return _decorate_user(row)


def set_user_mfa_secret(user_id, secret):

    db = get_db()

    encrypted_secret = encrypt_mfa_secret(secret)

    db.execute(
        """
        UPDATE users
        SET mfa_secret = ?
        WHERE id = ?
        """,
        (encrypted_secret, user_id)
    )

    db.commit()


# =====================================
# LOAN INTEGRITY
# =====================================

def _loan_payload(row):

    return {
        "id": row["id"],
        "user_id": row["user_id"],
        "customer_name_enc": row["customer_name_enc"],
        "amount_enc": row["amount_enc"],
        "purpose_enc": row["purpose_enc"],
        "status": row["status"]
    }


def _decorate_loan(row):

    item = dict(row)

    item["customer_name"] = decrypt_text(
        item["customer_name_enc"]
    )

    item["purpose"] = decrypt_text(
        item["purpose_enc"]
    )

    item["amount"] = float(
        decrypt_text(item["amount_enc"])
    )

    item["integrity_ok"] = verify_signature(
        _loan_payload(row),
        row["integrity_signature"]
    )

    return item


# =====================================
# CREATE LOAN
# =====================================

def create_loan(user_id, customer_name, amount, purpose):

    db = get_db()

    name_enc = encrypt_text(customer_name)
    purpose_enc = encrypt_text(purpose)
    amount_enc = encrypt_text(str(amount))

    cursor = db.execute(
        """
        INSERT INTO loans (
            user_id,
            customer_name_enc,
            amount,
            amount_enc,
            purpose_enc,
            status,
            integrity_signature
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user_id,
            name_enc,
            0,
            amount_enc,
            purpose_enc,
            "Pending",
            "pending"
        )
    )

    loan_id = cursor.lastrowid

    row = db.execute(
        "SELECT * FROM loans WHERE id = ?",
        (loan_id,)
    ).fetchone()

    signature = sign_record(
        _loan_payload(row)
    )

    db.execute(
        """
        UPDATE loans
        SET integrity_signature = ?
        WHERE id = ?
        """,
        (signature, loan_id)
    )

    db.commit()


# =====================================
# RETRIEVE LOANS
# =====================================

def get_customer_loans(user_id):

    rows = get_db().execute(
        """
        SELECT * FROM loans
        WHERE user_id = ?
        ORDER BY id DESC
        """,
        (user_id,)
    ).fetchall()

    return [
        _decorate_loan(row)
        for row in rows
    ]


def get_all_loans():

    rows = get_db().execute(
        """
        SELECT loans.*, users.username
        FROM loans
        JOIN users ON users.id = loans.user_id
        ORDER BY loans.id DESC
        """
    ).fetchall()

    return [
        _decorate_loan(row)
        for row in rows
    ]


# =====================================
# VERIFY LOAN
# =====================================

def verify_loan(loan_id):

    row = get_db().execute(
        "SELECT * FROM loans WHERE id = ?",
        (loan_id,)
    ).fetchone()

    return bool(
        row and verify_signature(
            _loan_payload(row),
            row["integrity_signature"]
        )
    )


# =====================================
# UPDATE LOAN STATUS
# =====================================

def update_loan_status(loan_id, status):

    if status not in ("Approved", "Rejected"):
        raise ValueError("Invalid loan status.")

    db = get_db()

    row = db.execute(
        "SELECT * FROM loans WHERE id = ?",
        (loan_id,)
    ).fetchone()

    if not row:
        return

    payload = _loan_payload(row)
    payload["status"] = status

    signature = sign_record(payload)

    db.execute(
        """
        UPDATE loans
        SET status = ?, integrity_signature = ?
        WHERE id = ?
        """,
        (status, signature, loan_id)
    )

    db.commit()
