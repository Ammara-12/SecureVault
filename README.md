# SecureVault Micro-Finance

A student information-security project demonstrating customer/staff roles, password hashing, TOTP MFA, encryption at rest for customer name and loan purpose, HMAC integrity checks, CSRF protection, and a local security-testing workflow.

## 1. Requirements
- Python 3.10 or newer
- VS Code (optional)
- Internet connection for the first dependency installation

## 2. Install and run (Windows PowerShell)
Open this folder in VS Code. In the terminal run:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python create_staff.py
python app.py
```

If PowerShell blocks activation, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` and activate again.

Open http://127.0.0.1:5000

## 3. First use
1. Register a customer account.
2. Log in with that account.
3. On first login, the app shows a TOTP secret. Enter it privately into any authenticator app that supports TOTP.
4. Enter the current six-digit code in the app to enable MFA.
5. Apply for a loan and view it on the customer dashboard.
6. Log out. Log in as staff using the credentials printed by `create_staff.py`.
7. Review and approve/reject the customer loan.

**Never send passwords, MFA codes, or secret-key file contents to anyone.** Do not include the MFA secret in screenshots.

## 4. Security notes
- Passwords are stored as Werkzeug scrypt hashes.
- Customer name and purpose are encrypted with Fernet. The amount remains numeric/plaintext in this educational version.
- Loan records are signed with HMAC-SHA256. The signing key is separate from the database file.
- Flask-WTF CSRF protection is enabled; all POST forms include CSRF tokens.
- Session cookies are HttpOnly and SameSite=Lax. Secure is enabled only when `SECUREVAULT_HTTPS=1`.
- Flask's built-in server and `debug=True` are for local development only. Do not expose this app to the public internet.
- Keep `secret.key`, `integrity.key`, and `session_secret.key` private and backed up. Losing a key can make encrypted data unreadable or invalidate signatures.
- This project is an educational prototype, not a production lending system.

## 5. Local HTTPS demonstration (optional)
Install pyOpenSSL: `pip install pyOpenSSL`. Then change the final app.run line to:
`app.run(host="127.0.0.1", port=5000, debug=False, ssl_context="adhoc")`
Set the environment variable before starting:
`$env:SECUREVAULT_HTTPS="1"`
Visit `https://127.0.0.1:5000` and accept the browser warning for the locally generated development certificate only. Do not use this self-signed certificate for a public deployment.

## 6. Safe network lab
Keep Kali and Metasploitable on a VirtualBox Host-only network. Do not use bridged networking or scan systems you do not own or have permission to test. Record the Nmap exposure findings as evidence; an open port/version is a potential risk indicator, not proof that a host is exploitable.

## 7. Test checklist
- [ ] Customer registration and login
- [ ] MFA setup and second-factor login
- [ ] Invalid password rejected
- [ ] Invalid MFA code rejected
- [ ] Customer can submit and view own loans
- [ ] Customer cannot open staff route
- [ ] Staff can review and update loan status
- [ ] Integrity check detects a changed record
- [ ] POST request without CSRF token is rejected
- [ ] Logout clears the session
