"""
Secure Login System

A Flask-based web application implementing secure authentication:
- User registration and login with bcrypt password hashing
- Input validation and parameterized SQL queries (SQL injection protection)
- Session-based login state with logout
- Optional Two-Factor Authentication (TOTP) via pyotp

Run with: python secure_login_system.py
Then visit http://127.0.0.1:5000
"""

import re
import sqlite3
import bcrypt
import pyotp
from flask import Flask, request, session, redirect, url_for, render_template_string

app = Flask(__name__)
app.secret_key = "change-this-secret-key-in-production"  # Use a securely generated key in production
DB_FILE = "users.db"


# ---------- Database Setup ----------

def get_db():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            totp_secret TEXT,
            two_fa_enabled INTEGER DEFAULT 0
        )
    """)
    conn.commit()
    conn.close()


# ---------- Validation ----------

def is_valid_username(username):
    return bool(re.match(r"^[A-Za-z0-9_]{3,20}$", username))


def is_valid_password(password):
    # Require at least 8 characters, one letter, and one digit
    return len(password) >= 8 and re.search(r"[A-Za-z]", password) and re.search(r"[0-9]", password)


# ---------- Auth Helpers ----------

def hash_password(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(password, password_hash):
    return bcrypt.checkpw(password.encode(), password_hash.encode())


def login_required(view):
    def wrapped(*args, **kwargs):
        if "username" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    wrapped.__name__ = view.__name__
    return wrapped


# ---------- Templates (inline for a single-file demo) ----------

BASE_STYLE = """
<style>
  body { font-family: Arial, sans-serif; max-width: 420px; margin: 60px auto; }
  input { width: 100%; padding: 8px; margin: 6px 0; box-sizing: border-box; }
  button { padding: 8px 16px; margin-top: 10px; }
  .msg { color: #b00020; margin: 10px 0; }
  .ok { color: #1a7f37; }
</style>
"""

REGISTER_PAGE = BASE_STYLE + """
<h2>Register</h2>
<p class="msg">{{ message }}</p>
<form method="POST">
  <input name="username" placeholder="Username (3-20 chars, letters/numbers/_)" required>
  <input name="password" type="password" placeholder="Password (min 8 chars, letter + digit)" required>
  <button type="submit">Register</button>
</form>
<p>Already have an account? <a href="{{ url_for('login') }}">Login</a></p>
"""

LOGIN_PAGE = BASE_STYLE + """
<h2>Login</h2>
<p class="msg">{{ message }}</p>
<form method="POST">
  <input name="username" placeholder="Username" required>
  <input name="password" type="password" placeholder="Password" required>
  <button type="submit">Login</button>
</form>
<p>No account? <a href="{{ url_for('register') }}">Register</a></p>
"""

TWOFA_PAGE = BASE_STYLE + """
<h2>Two-Factor Authentication</h2>
<p class="msg">{{ message }}</p>
<form method="POST">
  <input name="token" placeholder="Enter 6-digit code" required>
  <button type="submit">Verify</button>
</form>
"""

DASHBOARD_PAGE = BASE_STYLE + """
<h2>Welcome, {{ username }}!</h2>
<p class="ok">You are securely logged in.</p>
{% if not two_fa_enabled %}
<p><a href="{{ url_for('setup_2fa') }}">Enable Two-Factor Authentication</a></p>
{% else %}
<p>Two-Factor Authentication is enabled on your account.</p>
{% endif %}
<p><a href="{{ url_for('logout') }}">Logout</a></p>
"""

SETUP_2FA_PAGE = BASE_STYLE + """
<h2>Set Up Two-Factor Authentication</h2>
<p>Scan this secret in your authenticator app (e.g. Google Authenticator):</p>
<p><strong>{{ secret }}</strong></p>
<form method="POST">
  <input name="token" placeholder="Enter 6-digit code to confirm" required>
  <button type="submit">Confirm & Enable</button>
</form>
"""


# ---------- Routes ----------

@app.route("/")
def index():
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    message = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not is_valid_username(username):
            message = "Username must be 3-20 characters (letters, numbers, underscore only)."
        elif not is_valid_password(password):
            message = "Password must be at least 8 characters and include a letter and a digit."
        else:
            conn = get_db()
            existing = conn.execute(
                "SELECT id FROM users WHERE username = ?", (username,)
            ).fetchone()
            if existing:
                message = "Username already taken."
            else:
                conn.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, hash_password(password)),
                )
                conn.commit()
                conn.close()
                return redirect(url_for("login"))
            conn.close()

    return render_template_string(REGISTER_PAGE, message=message)


@app.route("/login", methods=["GET", "POST"])
def login():
    message = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_db()
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        conn.close()

        if user and verify_password(password, user["password_hash"]):
            if user["two_fa_enabled"]:
                session["pending_user"] = username
                return redirect(url_for("verify_2fa"))
            session["username"] = username
            return redirect(url_for("dashboard"))
        else:
            message = "Invalid username or password."

    return render_template_string(LOGIN_PAGE, message=message)


@app.route("/verify-2fa", methods=["GET", "POST"])
def verify_2fa():
    message = ""
    pending_user = session.get("pending_user")
    if not pending_user:
        return redirect(url_for("login"))

    if request.method == "POST":
        token = request.form.get("token", "").strip()
        conn = get_db()
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (pending_user,)
        ).fetchone()
        conn.close()

        totp = pyotp.TOTP(user["totp_secret"])
        if totp.verify(token, valid_window=1):
            session.pop("pending_user", None)
            session["username"] = pending_user
            return redirect(url_for("dashboard"))
        else:
            message = "Invalid or expired code. Please try again."

    return render_template_string(TWOFA_PAGE, message=message)


@app.route("/setup-2fa", methods=["GET", "POST"])
@login_required
def setup_2fa():
    conn = get_db()
    user = conn.execute(
        "SELECT * FROM users WHERE username = ?", (session["username"],)
    ).fetchone()

    if not user["totp_secret"]:
        secret = pyotp.random_base32()
        conn.execute(
            "UPDATE users SET totp_secret = ? WHERE username = ?",
            (secret, session["username"]),
        )
        conn.commit()
    else:
        secret = user["totp_secret"]

    if request.method == "POST":
        token = request.form.get("token", "").strip()
        totp = pyotp.TOTP(secret)
        if totp.verify(token, valid_window=1):
            conn.execute(
                "UPDATE users SET two_fa_enabled = 1 WHERE username = ?",
                (session["username"],),
            )
            conn.commit()
            conn.close()
            return redirect(url_for("dashboard"))

    conn.close()
    return render_template_string(SETUP_2FA_PAGE, secret=secret)


@app.route("/dashboard")
@login_required
def dashboard():
    conn = get_db()
    user = conn.execute(
        "SELECT * FROM users WHERE username = ?", (session["username"],)
    ).fetchone()
    conn.close()
    return render_template_string(
        DASHBOARD_PAGE, username=session["username"], two_fa_enabled=user["two_fa_enabled"]
    )


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    init_db()
    app.run(debug=False, port=5000)
