from app import app

app.config["TESTING"] = True

client = app.test_client()

# Simulate an authenticated administrator session
with client.session_transaction() as session:
    session["user_id"] = 1
    session["username"] = "AdminTest"
    session["role"] = "admin"

print("\nSECUREVAULT ADMIN DASHBOARD TEST")
print("================================")

response = client.get("/admin")

print("HTTP Status:", response.status_code)

if response.status_code == 200:
    print("Admin Dashboard Access: PASSED")
else:
    print("Admin Dashboard Access: FAILED")

page = response.get_data(as_text=True)

if "Create New User" in page:
    print("Create User Section: PASSED")
else:
    print("Create User Section: FAILED")

if "Registered Users" in page:
    print("Registered Users Section: PASSED")
else:
    print("Registered Users Section: FAILED")

if "Administrator Dashboard" in page:
    print("Dashboard Heading: PASSED")
else:
    print("Dashboard Heading: FAILED")

print("================================")