
from app import app
from database import get_db, log_security_event, get_security_logs

with app.app_context():

    db = get_db()

    # Insert a test security activity
    log_security_event(
        user_id=None,
        username="SecurityTest",
        action="TEST_EVENT",
        details="Testing SecureVault security activity logging.",
        ip_address="127.0.0.1"
    )

    # Retrieve the recorded activities
    logs = get_security_logs()

    print("\nSECUREVAULT SECURITY LOG TEST")
    print("=============================")

    for log in logs[:5]:
        print(
            log["action"],
            "|",
            log["username"],
            "|",
            log["details"]
        )

    test_found = any(
        log["action"] == "TEST_EVENT"
        and log["username"] == "SecurityTest"
        for log in logs
    )

    print("\n=============================")

    if test_found:
        print("SECURITY LOG TEST PASSED!")
    else:
        print("SECURITY LOG TEST FAILED!")
