
from app import app
from database import get_db

client = app.test_client()

with app.app_context():

    db = get_db()

    auditor = db.execute(
        "SELECT id, username FROM users WHERE role='auditor' LIMIT 1"
    ).fetchone()

    if not auditor:
        print("No auditor account found.")
        raise SystemExit

    with client.session_transaction() as session:
        session["user_id"] = auditor["id"]
        session["username"] = auditor["username"]
        session["role"] = "auditor"

    response = client.get("/auditor")

    print("\nAUDITOR DASHBOARD TEST")
    print("======================")
    print("HTTP Status:", response.status_code)

    page = response.get_data(as_text=True)

    if "Security Activity Logs" in page:
        print("Security logs section: PASSED")
    else:
        print("Security logs section: FAILED")

    if "TEST_EVENT" in page:
        print("Test event visibility: PASSED")
    else:
        print("Test event visibility: FAILED")

    if response.status_code == 200:
        print("\nAUDITOR DASHBOARD TEST PASSED!")
    else:
        print("\nAUDITOR DASHBOARD TEST FAILED!")
