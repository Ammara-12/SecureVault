
import os
import base64
import io
import logging
import time
from collections import defaultdict, deque
from functools import wraps

import qrcode

from flask import (
    Flask,
    render_template,
    render_template_string,
    request,
    redirect,
    url_for,
    session,
    flash,
    abort
)

from flask_wtf.csrf import CSRFProtect

from config import Config

from database import (
    init_db,
    get_db,
    create_user,
    get_user_by_username,
    get_user_by_id,
    create_loan,
    get_customer_loans,
    get_all_loans,
    update_loan_status,
    verify_loan,
    log_security_event,
    get_security_logs,
    set_user_mfa_secret
)

from security import (
    hash_password,
    verify_password,
    generate_mfa_secret,
    verify_mfa_code,
    get_mfa_provisioning_uri
)


# =====================================
# APPLICATION CONFIGURATION
# =====================================

app = Flask(__name__)

app.config.from_object(Config)

CSRFProtect(app)

logging.basicConfig(level=logging.INFO)


with app.app_context():
    init_db()


# =====================================
# RATE LIMITING CONFIGURATION
# =====================================

LOGIN_ATTEMPT_LIMIT = 5
LOGIN_ATTEMPT_WINDOW = 300

MFA_ATTEMPT_LIMIT = 5
MFA_ATTEMPT_WINDOW = 300


# =====================================
# LOGIN RATE LIMITING
# =====================================

login_attempts = defaultdict(deque)


def get_login_attempt_key(username):

    ip_address = request.remote_addr or "unknown"

    return (
        ip_address,
        username.lower()
    )


def cleanup_login_attempts():

    current_time = time.monotonic()

    expired_keys = []

    for key, attempts in login_attempts.items():

        while (
            attempts
            and current_time - attempts[0]
            >= LOGIN_ATTEMPT_WINDOW
        ):
            attempts.popleft()

        if not attempts:
            expired_keys.append(key)

    for key in expired_keys:
        del login_attempts[key]


def is_login_blocked(key):

    cleanup_login_attempts()

    return (
        len(login_attempts[key])
        >= LOGIN_ATTEMPT_LIMIT
    )


def record_failed_login_attempt(key):

    login_attempts[key].append(
        time.monotonic()
    )


def clear_login_attempts(key):

    login_attempts.pop(key, None)


# =====================================
# MFA RATE LIMITING
# =====================================

mfa_attempts = defaultdict(deque)


def get_mfa_attempt_key(user_id, purpose):

    return (
        request.remote_addr or "unknown",
        user_id,
        purpose
    )


def cleanup_mfa_attempts():

    current_time = time.monotonic()

    expired_keys = []

    for key, attempts in mfa_attempts.items():

        while (
            attempts
            and current_time - attempts[0]
            >= MFA_ATTEMPT_WINDOW
        ):
            attempts.popleft()

        if not attempts:
            expired_keys.append(key)

    for key in expired_keys:
        del mfa_attempts[key]


def is_mfa_blocked(key):

    cleanup_mfa_attempts()

    return (
        len(mfa_attempts[key])
        >= MFA_ATTEMPT_LIMIT
    )


def record_failed_mfa_attempt(key):

    mfa_attempts[key].append(
        time.monotonic()
    )


def clear_mfa_attempts(key):

    mfa_attempts.pop(key, None)


# =====================================
# SECURITY ACTIVITY LOGGING
# =====================================

def record_event(
    user_id,
    username,
    action,
    details=""
):

    try:

        log_security_event(
            user_id,
            username,
            action,
            details,
            request.remote_addr
        )

    except Exception:

        app.logger.exception(
            "Could not save security activity."
        )


# =====================================
# AUTHENTICATION DECORATORS
# =====================================

def login_required(view):

    @wraps(view)
    def wrapped(*args, **kwargs):

        if not session.get("user_id"):

            flash(
                "Please log in first.",
                "warning"
            )

            return redirect(
                url_for("login")
            )

        return view(*args, **kwargs)

    return wrapped


def role_required(role):

    def decorator(view):

        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):

            if session.get("role") != role:
                abort(403)

            return view(*args, **kwargs)

        return wrapped

    return decorator


# =====================================
# LOGIN COMPLETION
# =====================================

def finish_login(user):

    session.clear()

    session.permanent = True

    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["role"] = user["role"]

    record_event(
        user["id"],
        user["username"],
        "LOGIN_SUCCESS",
        "User successfully logged in."
    )

    role_dashboards = {
        "customer": "dashboard",
        "loan_officer": "staff_dashboard",
        "auditor": "auditor_dashboard",
        "admin": "admin_dashboard"
    }

    dashboard = role_dashboards.get(
        user["role"]
    )

    if not dashboard:

        session.clear()
        abort(403)

    return redirect(
        url_for(dashboard)
    )


# =====================================
# QR CODE GENERATION
# =====================================

def generate_qr_code(provisioning_uri):

    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=4
    )

    qr.add_data(provisioning_uri)

    qr.make(fit=True)

    image = qr.make_image(
        fill_color="black",
        back_color="white"
    )

    image_buffer = io.BytesIO()

    image.save(
        image_buffer,
        format="PNG"
    )

    image_buffer.seek(0)

    return base64.b64encode(
        image_buffer.getvalue()
    ).decode("utf-8")


# =====================================
# HOME PAGE
# =====================================

@app.route("/")
def index():

    return render_template("index.html")


# =====================================
# CUSTOMER REGISTRATION
# =====================================

@app.route(
    "/register",
    methods=["GET", "POST"]
)
def register():

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()

        password = request.form.get(
            "password", ""
        )

        if len(username) < 3:

            flash(
                "Username must contain at least 3 characters.",
                "danger"
            )

        elif len(password) < 10:

            flash(
                "Password must contain at least 10 characters.",
                "danger"
            )

        else:

            try:

                create_user(
                    username,
                    hash_password(password),
                    "customer"
                )

                new_user = get_user_by_username(
                    username
                )

                if new_user:

                    record_event(
                        new_user["id"],
                        username,
                        "USER_REGISTERED",
                        "New customer account registered."
                    )

                flash(
                    "Account created. You can now log in.",
                    "success"
                )

                return redirect(
                    url_for("login")
                )

            except ValueError as exc:

                flash(
                    str(exc),
                    "danger"
                )

    return render_template("register.html")


# =====================================
# USER LOGIN WITH RATE LIMITING
# =====================================

@app.route(
    "/login",
    methods=["GET", "POST"]
)
def login():

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()

        password = request.form.get(
            "password", ""
        )

        attempt_key = get_login_attempt_key(
            username
        )

        if is_login_blocked(attempt_key):

            record_event(
                None,
                username or "Unknown",
                "LOGIN_RATE_LIMITED",
                "Login blocked after repeated failed password attempts."
            )

            flash(
                "Too many failed attempts. Please wait 5 minutes before trying again.",
                "danger"
            )

            return render_template(
                "login.html"
            ), 429

        user = get_user_by_username(username)

        if (
            not user
            or not verify_password(
                password,
                user["password_hash"]
            )
        ):

            record_failed_login_attempt(
                attempt_key
            )

            record_event(
                user["id"] if user else None,
                username or "Unknown",
                "LOGIN_FAILED",
                "Invalid username or password."
            )

            flash(
                "Invalid username or password.",
                "danger"
            )

            return render_template(
                "login.html"
            )

        clear_login_attempts(attempt_key)

        session.clear()

        session["pending_user_id"] = user["id"]

        if user["mfa_enabled"]:

            return redirect(
                url_for("mfa_login")
            )

        if not user["mfa_secret"]:

            secret = generate_mfa_secret()

            set_user_mfa_secret(
                user["id"],
                secret
            )

        return redirect(
            url_for("mfa_setup")
        )

    return render_template("login.html")


# =====================================
# MFA SETUP WITH RATE LIMITING
# =====================================

@app.route(
    "/mfa-setup",
    methods=["GET", "POST"]
)
def mfa_setup():

    user_id = session.get("pending_user_id")

    if not user_id:

        return redirect(
            url_for("login")
        )

    user = get_user_by_id(user_id)

    if not user:

        session.clear()

        return redirect(
            url_for("login")
        )

    if user["mfa_enabled"]:

        return redirect(
            url_for("mfa_login")
        )

    secret = user["mfa_secret"]

    if not secret:

        secret = generate_mfa_secret()

        set_user_mfa_secret(
            user_id,
            secret
        )

    provisioning_uri = get_mfa_provisioning_uri(
        secret,
        user["username"]
    )

    qr_code = generate_qr_code(
        provisioning_uri
    )

    attempt_key = get_mfa_attempt_key(
        user_id,
        "setup"
    )

    if request.method == "POST":

        if is_mfa_blocked(attempt_key):

            record_event(
                user_id,
                user["username"],
                "MFA_SETUP_RATE_LIMITED",
                "MFA setup temporarily blocked after repeated incorrect codes."
            )

            flash(
                "Too many incorrect codes. Please wait 5 minutes.",
                "danger"
            )

            return render_template(
                "mfa_setup.html",
                secret=secret,
                username=user["username"],
                qr_code=qr_code
            ), 429

        code = request.form.get(
            "code", ""
        ).strip()

        if verify_mfa_code(secret, code):

            clear_mfa_attempts(attempt_key)

            db = get_db()

            db.execute(
                """
                UPDATE users
                SET mfa_enabled=1
                WHERE id=?
                """,
                (user_id,)
            )

            db.commit()

            record_event(
                user_id,
                user["username"],
                "MFA_ENABLED",
                "Multi-factor authentication was enabled."
            )

            user = get_user_by_id(user_id)

            return finish_login(user)

        record_failed_mfa_attempt(attempt_key)

        record_event(
            user_id,
            user["username"],
            "MFA_SETUP_FAILED",
            "Incorrect code entered during MFA setup."
        )

        flash(
            "The verification code is incorrect. Try again.",
            "danger"
        )

    return render_template(
        "mfa_setup.html",
        secret=secret,
        username=user["username"],
        qr_code=qr_code
    )


# =====================================
# MFA LOGIN WITH RATE LIMITING
# =====================================

@app.route(
    "/mfa-login",
    methods=["GET", "POST"]
)
def mfa_login():

    user_id = session.get("pending_user_id")

    if not user_id:

        return redirect(
            url_for("login")
        )

    user = get_user_by_id(user_id)

    if (
        not user
        or not user["mfa_enabled"]
        or not user["mfa_secret"]
    ):

        session.clear()

        return redirect(
            url_for("login")
        )

    attempt_key = get_mfa_attempt_key(
        user_id,
        "login"
    )

    if request.method == "POST":

        if is_mfa_blocked(attempt_key):

            record_event(
                user_id,
                user["username"],
                "MFA_LOGIN_RATE_LIMITED",
                "MFA login temporarily blocked after repeated incorrect codes."
            )

            flash(
                "Too many incorrect codes. Please wait 5 minutes.",
                "danger"
            )

            return render_template(
                "mfa_verify.html"
            ), 429

        code = request.form.get(
            "code", ""
        ).strip()

        if verify_mfa_code(
            user["mfa_secret"],
            code
        ):

            clear_mfa_attempts(attempt_key)

            return finish_login(user)

        record_failed_mfa_attempt(attempt_key)

        record_event(
            user_id,
            user["username"],
            "MFA_LOGIN_FAILED",
            "Incorrect MFA verification code."
        )

        flash(
            "The verification code is incorrect.",
            "danger"
        )

    return render_template("mfa_verify.html")


# =====================================
# CUSTOMER DASHBOARD
# =====================================

@app.route("/dashboard")
@role_required("customer")
def dashboard():

    loans = get_customer_loans(
        session["user_id"]
    )

    return render_template(
        "dashboard.html",
        loans=loans
    )


# =====================================
# CUSTOMER LOAN APPLICATION
# =====================================

@app.route(
    "/apply-loan",
    methods=["GET", "POST"]
)
@role_required("customer")
def apply_loan():

    if request.method == "POST":

        name = request.form.get(
            "customer_name", ""
        ).strip()

        purpose = request.form.get(
            "purpose", ""
        ).strip()

        try:

            amount = float(
                request.form.get("amount", "")
            )

        except (ValueError, TypeError):

            amount = 0

        if (
            not name
            or not purpose
            or amount <= 0
            or amount > 10000000
        ):

            flash(
                "Enter valid details and an amount greater than 0.",
                "danger"
            )

        else:

            create_loan(
                session["user_id"],
                name,
                amount,
                purpose
            )

            record_event(
                session["user_id"],
                session["username"],
                "LOAN_SUBMITTED",
                "Loan application submitted."
            )

            flash(
                "Your loan application has been submitted.",
                "success"
            )

            return redirect(
                url_for("dashboard")
            )

    return render_template("apply_loan.html")


# =====================================
# LOAN OFFICER DASHBOARD
# =====================================

@app.route("/staff")
@role_required("loan_officer")
def staff_dashboard():

    return render_template(
        "staff_dashboard.html",
        loans=get_all_loans()
    )


# =====================================
# LOAN OFFICER APPROVAL / REJECTION
# =====================================

@app.route(
    "/staff/loan/<int:loan_id>",
    methods=["POST"]
)
@role_required("loan_officer")
def staff_update_loan(loan_id):

    status = request.form.get("status")

    if status not in (
        "Approved",
        "Rejected"
    ):

        abort(400)

    if not verify_loan(loan_id):

        record_event(
            session["user_id"],
            session["username"],
            "LOAN_INTEGRITY_FAILURE",
            f"Integrity verification failed for loan ID {loan_id}."
        )

        flash(
            "Integrity check failed. This record was not changed.",
            "danger"
        )

        return redirect(
            url_for("staff_dashboard")
        )

    update_loan_status(
        loan_id,
        status
    )

    record_event(
        session["user_id"],
        session["username"],
        "LOAN_" + status.upper(),
        f"Loan ID {loan_id} was marked {status.lower()}."
    )

    flash(
        f"Loan #{loan_id} marked {status.lower()}.",
        "success"
    )

    return redirect(
        url_for("staff_dashboard")
    )


# =====================================
# AUDITOR DASHBOARD
# =====================================

@app.route("/auditor")
@role_required("auditor")
def auditor_dashboard():

    loans = get_all_loans()

    security_logs = get_security_logs()

    return render_template_string("""
    <!DOCTYPE html>
    <html>
    <head>
        <title>SecureVault Auditor Dashboard</title>
    </head>

    <body>

        <h1>Auditor Dashboard</h1>

        <p>Welcome, {{ username }}.</p>

        <h2>Loan Records (Read Only)</h2>

        <table border="1" cellpadding="8">

            <tr>
                <th>Loan ID</th>
                <th>Username</th>
                <th>Amount</th>
                <th>Status</th>
                <th>Integrity</th>
            </tr>

            {% for loan in loans %}

            <tr>
                <td>{{ loan.id }}</td>
                <td>{{ loan.username }}</td>
                <td>{{ loan.amount }}</td>
                <td>{{ loan.status }}</td>

                <td>
                    {{ "Valid" if loan.integrity_ok else "Invalid" }}
                </td>
            </tr>

            {% endfor %}

        </table>

        <hr>

        <h2>Security Activity Logs</h2>

        <table border="1" cellpadding="8">

            <tr>
                <th>Log ID</th>
                <th>User</th>
                <th>Action</th>
                <th>Details</th>
                <th>IP Address</th>
                <th>Timestamp</th>
            </tr>

            {% for log in security_logs %}

            <tr>
                <td>{{ log.id }}</td>
                <td>{{ log.username }}</td>
                <td>{{ log.action }}</td>
                <td>{{ log.details }}</td>
                <td>{{ log.ip_address }}</td>
                <td>{{ log.created_at }}</td>
            </tr>

            {% endfor %}

        </table>

        <br>

        <form method="POST"
              action="{{ url_for('logout') }}">

            <input type="hidden"
                   name="csrf_token"
                   value="{{ csrf_token() }}">

            <button type="submit">
                Logout
            </button>

        </form>

    </body>
    </html>
    """,
    loans=loans,
    security_logs=security_logs,
    username=session["username"])


# =====================================
# ADMINISTRATOR DASHBOARD
# =====================================

@app.route("/admin")
@role_required("admin")
def admin_dashboard():

    db = get_db()

    users = db.execute(
        """
        SELECT id, username, role, mfa_enabled, created_at
        FROM users
        ORDER BY id
        """
    ).fetchall()

    loans = get_all_loans()

    return render_template_string("""
    <!DOCTYPE html>
    <html>

    <head>
        <title>SecureVault Administrator Dashboard</title>
    </head>

    <body>

        <h1>Administrator Dashboard</h1>

        <p>Welcome, {{ username }}.</p>

        <h2>System Overview</h2>

        <p>Total users: {{ users|length }}</p>

        <p>Total loan records: {{ loans|length }}</p>

        <hr>

        <h2>Create New User</h2>

        <form method="POST"
              action="{{ url_for('admin_create_user') }}">

            <input type="hidden"
                   name="csrf_token"
                   value="{{ csrf_token() }}">

            <p>
                Username:

                <input type="text"
                       name="username"
                       minlength="3"
                       required>
            </p>

            <p>
                Password:

                <input type="password"
                       name="password"
                       minlength="10"
                       required>
            </p>

            <p>
                Select Role:

                <select name="role" required>

                    <option value="customer">
                        Customer
                    </option>

                    <option value="loan_officer">
                        Loan Officer
                    </option>

                    <option value="auditor">
                        Auditor
                    </option>

                    <option value="admin">
                        Administrator
                    </option>

                </select>
            </p>

            <button type="submit">
                Create User
            </button>

        </form>

        <hr>

        <h2>Registered Users</h2>

        <table border="1" cellpadding="8">

            <tr>
                <th>ID</th>
                <th>Username</th>
                <th>Role</th>
                <th>MFA Enabled</th>
            </tr>

            {% for user in users %}

            <tr>
                <td>{{ user.id }}</td>
                <td>{{ user.username }}</td>
                <td>{{ user.role }}</td>

                <td>
                    {{ "Yes" if user.mfa_enabled else "No" }}
                </td>
            </tr>

            {% endfor %}

        </table>

        <br>

        <form method="POST"
              action="{{ url_for('logout') }}">

            <input type="hidden"
                   name="csrf_token"
                   value="{{ csrf_token() }}">

            <button type="submit">
                Logout
            </button>

        </form>

    </body>
    </html>
    """,
    users=users,
    loans=loans,
    username=session["username"])


# =====================================
# ADMINISTRATOR CREATE USER
# =====================================

@app.route(
    "/admin/create-user",
    methods=["POST"]
)
@role_required("admin")
def admin_create_user():

    username = request.form.get(
        "username", ""
    ).strip()

    password = request.form.get(
        "password", ""
    )

    role = request.form.get("role", "")

    allowed_roles = (
        "customer",
        "loan_officer",
        "auditor",
        "admin"
    )

    if len(username) < 3:

        flash(
            "Username must contain at least 3 characters.",
            "danger"
        )

        return redirect(
            url_for("admin_dashboard")
        )

    if len(password) < 10:

        flash(
            "Password must contain at least 10 characters.",
            "danger"
        )

        return redirect(
            url_for("admin_dashboard")
        )

    if role not in allowed_roles:
        abort(400)

    try:

        create_user(
            username,
            hash_password(password),
            role
        )

        record_event(
            session["user_id"],
            session["username"],
            "ADMIN_USER_CREATED",
            f"Created account '{username}' with role '{role}'."
        )

        flash(
            "User account created successfully. MFA will be set up at first login.",
            "success"
        )

    except ValueError as exc:

        flash(
            str(exc),
            "danger"
        )

    return redirect(
        url_for("admin_dashboard")
    )


# =====================================
# LOGOUT
# =====================================

@app.route(
    "/logout",
    methods=["POST"]
)
@login_required
def logout():

    user_id = session["user_id"]

    username = session["username"]

    record_event(
        user_id,
        username,
        "LOGOUT",
        "User logged out."
    )

    session.clear()

    flash(
        "You have been logged out.",
        "success"
    )

    return redirect(
        url_for("index")
    )


# =====================================
# ERROR HANDLERS
# =====================================

@app.errorhandler(403)
def forbidden(_):

    return render_template(
        "error.html",
        code=403,
        message="You do not have permission to access this page."
    ), 403


@app.errorhandler(404)
def not_found(_):

    return render_template(
        "error.html",
        code=404,
        message="The page or record was not found."
    ), 404


# =====================================
# RUN APPLICATION
# =====================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
