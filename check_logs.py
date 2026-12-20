from app import app
from database import get_db

with app.app_context():

    db = get_db()

    tables = db.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    ).fetchall()

    print("\nDATABASE TABLES")
    print("================")

    for table in tables:
        print(table["name"])

    log_table = db.execute(
        "SELECT name FROM sqlite_master WHERE name='security_logs'"
    ).fetchone()

    if log_table:
        print("\nSUCCESS: Security logs table exists!")
    else:
        print("\nERROR: Security logs table not found!")