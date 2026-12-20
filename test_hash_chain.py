
import sqlite3
from flask import Flask

from config import Config
from database import verify_security_log_chain

app = Flask(__name__)
app.config.from_object(Config)

# Use the copied test database
app.config["DATABASE"] = "securevault_test2.db"

with app.app_context():

    db = sqlite3.connect(app.config["DATABASE"])
    db.row_factory = sqlite3.Row

    # Check whether security logs exist
    row = db.execute(
        "SELECT id FROM security_logs ORDER BY id LIMIT 1"
    ).fetchone()

    if row is None:
        print("No security logs found in the test database.")

    else:
        log_id = row["id"]

        # Deliberately modify one security log
        db.execute(
            """
            UPDATE security_logs
            SET details = COALESCE(details, '') || ' [TAMPER TEST]'
            WHERE id = ?
            """,
            (log_id,)
        )

        db.commit()
        db.close()

        print("Test log modified. Checking hash chain...")

        result = verify_security_log_chain()
        print(result)
