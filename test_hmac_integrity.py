from app import app
from database import get_all_loans, verify_loan

with app.app_context():

    print("\nSECUREVAULT HMAC INTEGRITY TEST")
    print("================================")

    loans = get_all_loans()

    if not loans:
        print("No loan records found.")

    else:

        for loan in loans:

            result = verify_loan(loan["id"])

            if result:
                print(f"Loan ID {loan['id']}: VALID")
            else:
                print(f"Loan ID {loan['id']}: TAMPERING DETECTED")

    print("================================")