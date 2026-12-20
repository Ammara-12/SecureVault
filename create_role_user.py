
from getpass import getpass

from app import app
from database import create_user, get_user_by_username
from security import hash_password


def main():

    print("\nSECUREVAULT - CREATE ROLE ACCOUNT")

    print("\nAvailable roles:")
    print("1. Auditor")
    print("2. Administrator")

    choice = input("\nSelect role (1 or 2): ").strip()

    if choice == "1":
        role = "auditor"

    elif choice == "2":
        role = "admin"

    else:
        print("Invalid selection.")
        return

    username = input("Enter username: ").strip()

    password = getpass("Enter password (minimum 10 characters): ")

    confirm = getpass("Confirm password: ")

    if len(username) < 3:
        print("Username must contain at least 3 characters.")
        return

    if len(password) < 10:
        print("Password must contain at least 10 characters.")
        return

    if password != confirm:
        print("Passwords do not match.")
        return

    with app.app_context():

        if get_user_by_username(username):
            print("This username already exists.")
            return

        create_user(
            username,
            hash_password(password),
            role
        )

    print("\nAccount created successfully!")
    print("Username:", username)
    print("Role:", role)


if __name__ == "__main__":
    main()
