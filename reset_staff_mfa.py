
import sqlite3
from config import Config

username = input("Enter staff username: ").strip()

connection = sqlite3.connect(Config.DATABASE)
connection.row_factory = sqlite3.Row

staff = connection.execute(
    "SELECT id, username, role FROM users WHERE username = ?",
    (username,)
).fetchone()

if staff and staff["role"] == "staff":
    connection.execute(
        "UPDATE users SET mfa_secret = NULL, mfa_enabled = 0 WHERE id = ?",
        (staff["id"],)
    )
    connection.commit()
    print("Staff MFA has been reset successfully.")
else:
    print("Staff account not found. No changes made.")

connection.close()
