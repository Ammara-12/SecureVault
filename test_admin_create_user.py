from app import app
from database import get_db

app.config["TESTING"] = True
app.config["WTF_CSRF_ENABLED"] = False

client = app.test_client()

# Simulate administrator session
with client.session_transaction() as session:
    session["user_id"] = 1
    session["username"] = "AdminTest"
    session["role"] = "admin"

print("\nADMIN USER CREATION TEST")
print("========================")

response = client.post(
    "/admin/create-user",
    data={
        "username": "admin_test_user",
        "password": "SecureTestPass123!",
        "role": "auditor"
    },
    follow_redirects=True
)

print("HTTP Status:", response.status_code)

page = response.get_data(as_text=True)

if response.status_code == 200:
    print("User Creation Request: PASSED")
else:
    print("User Creation Request: FAILED")

if "admin_test_user" in page:
    print("New User Display: PASSED")
else:
    print("New User Display: FAILED")

print("========================")