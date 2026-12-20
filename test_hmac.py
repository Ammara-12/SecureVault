
import sqlite3
from pathlib import Path

db_path = Path(__file__).resolve().parent / "securevault_test.db"

print("Database path:", db_path)
print("File exists:", db_path.exists())
print("File size:", db_path.stat().st_size if db_path.exists() else "Missing")

connection = sqlite3.connect(str(db_path))

tables = connection.execute(
    "SELECT name FROM sqlite_master WHERE type='table'"
).fetchall()

print("Tables found:", tables)

connection.close()
