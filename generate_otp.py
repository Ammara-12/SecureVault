
import getpass
import pyotp

print("\nSecureVault - MFA OTP Generator")
print("--------------------------------")

secret = getpass.getpass("Enter your MFA secret key: ")

try:
    otp = pyotp.TOTP(secret).now()
    print("\nYour 6-digit OTP is:", otp)
    print("Enter this code on your SecureVault MFA page.")
except Exception:
    print("Invalid MFA secret. Please check and try again.")
