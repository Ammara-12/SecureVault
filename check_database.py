
import sqlite3
from pathlib import Path

db_path = Path("securevault_test.db").resolve()

print("Database location:", db_path)
print("File exists:", db_path.exists())

if db_path.exists():
    print("File size:", db_path.stat().st_size, "bytes")

    connection = sqlite3.connect(str(db_path))

    tables = connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    ).fetchall()

    print("Tables found:", tables)

    connection.close()
