# SecureVault – Secure Micro-Finance Management System

## Project Overview
SecureVault is a Flask-based web application designed to manage micro-finance operations securely. It provides customer management, loan applications, loan approval workflows, and role-based access control.

## Technologies Used
- Python
- Flask
- SQLite
- HTML/CSS
- Werkzeug
- PyOTP
- Cryptography (AES-256-GCM and HMAC-SHA256)
- Flask-WTF

## Security Features
- Password hashing using Scrypt.
- Multi-Factor Authentication (MFA) using OTP.
- AES-256-GCM encryption for sensitive records.
- HMAC-SHA256 integrity verification.
- Hash-chained security logs.
- Role-Based Access Control (RBAC).
- CSRF protection.
- Session security.
- Login and MFA rate limiting.

## User Roles
- Customer
- Loan Officer
- Auditor
- Administrator

## Installation and Execution

### 1. Clone the Repository
```bash
git clone https://github.com/Ammara-12/SecureVault.git
cd SecureVault
```

### 2. Create a Virtual Environment
```bash
python -m venv .venv
```

### 3. Activate the Environment

Windows:
```powershell
.venv\Scripts\activate
```

### 4. Install Dependencies
```bash
pip install -r requirements.txt
```

### 5. Configure the Application
Generate fresh encryption and application secret keys using the project's secure key-generation process. Configure the application settings and database path before starting the application.

Never reuse or publish private keys from another installation.

### 6. Initialize the Database
Initialize the SQLite database using the database initialization procedure provided in the project source code.

### 7. Run the Application
```bash
python app.py
```

Open the application in your browser:
http://127.0.0.1:5000

## Testing
The project includes test scripts for:
- Authentication and authorization
- Encryption
- HMAC integrity verification
- Security log integrity
- Role-based access control
- Administrative operations

## Important Security Notes
- Database files and private encryption keys are excluded from the public repository.
- A fresh installation requires new keys and database initialization.
- The application is intended for academic demonstration and local testing, not production deployment.
- HTTPS/TLS has not been configured in the current demonstration version.

## Author
Ammara Qaiser

## Repository
https://github.com/Ammara-12/SecureVault
