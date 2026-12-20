
from getpass import getpass
from werkzeug.security import generate_password_hash

from app import app
from database import create_user, get_user_by_username


def main():

    print("Create the initial SecureVault staff account.")

    username = input("Staff username: ").strip()

    password = getpass(
        "Staff password (at least 10 characters): "
    )

    confirm = getpass("Confirm password: ")

    if len(username) < 3 or len(password) < 10:

        raise SystemExit(
            "Username must be at least 3 characters and password at least 10."
        )

    if password != confirm:

        raise SystemExit("Passwords do not match.")

    with app.app_context():

        if get_user_by_username(username):

            raise SystemExit("That username already exists.")

        create_user(
            username,
            generate_password_hash(
                password,
                method="scrypt"
            ),
            "loan_officer"
        )

    print("Loan officer account created successfully.")
    print("Keep the password private.")


if __name__ == "__main__":
    main()
