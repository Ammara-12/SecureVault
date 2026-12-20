
from app import app
from database import get_db

roles = {
    "customer": "/dashboard",
    "loan_officer": "/staff",
    "auditor": "/auditor",
    "admin": "/admin"
}

protected_pages = [
    "/dashboard",
    "/staff",
    "/auditor",
    "/admin"
]

client = app.test_client()

with app.app_context():

    db = get_db()

    users = {}

    for role in roles:

        user = db.execute(
            "SELECT id, username FROM users WHERE role=? LIMIT 1",
            (role,)
        ).fetchone()

        if not user:
            print("Missing account for role:", role)
            raise SystemExit

        users[role] = dict(user)


print("\nSECUREVAULT RBAC TEST")
print("=====================")

all_passed = True

for role, user in users.items():

    print("\nTesting role:", role)

    with client.session_transaction() as session:

        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["role"] = role
        session.permanent = True

    for page in protected_pages:

        response = client.get(page)

        expected_page = roles[role]

        if page == expected_page:
            passed = response.status_code == 200
        else:
            passed = response.status_code == 403

        result = "PASSED" if passed else "FAILED"

        print(page, "->", response.status_code, result)

        if not passed:
            all_passed = False

print("\n=====================")

if all_passed:
    print("ALL RBAC TESTS PASSED!")
else:
    print("SOME RBAC TESTS FAILED!")
