import os
import re
import hmac
import hashlib
import secrets
import smtplib
import logging
import sqlite3
import string

from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from functools import wraps
from getpass import getpass
from urllib.parse import quote

from flask import (
    Flask, request, redirect, session,
    render_template_string, jsonify, url_for
)
from werkzeug.security import generate_password_hash, check_password_hash

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

# ---------------- CONFIG ----------------

app = Flask(__name__)

SECRET_KEY_DIR = os.path.join(os.path.expanduser("~"), ".multi_loader_panel")
SECRET_KEY_FILE = os.path.join(SECRET_KEY_DIR, "secret_key")

def load_secret_key():
    env_key = os.environ.get("SECRET_KEY", "").strip()
    if env_key:
        return env_key
    os.makedirs(SECRET_KEY_DIR, mode=0o700, exist_ok=True)
    try:
        with open(SECRET_KEY_FILE, "a+", encoding="utf-8") as key_file:
            key_file.seek(0)
            saved_key = key_file.read().strip()
            if not saved_key:
                saved_key = secrets.token_urlsafe(48)
                key_file.seek(0)
                key_file.write(saved_key)
                key_file.truncate()
        try:
            os.chmod(SECRET_KEY_FILE, 0o600)
        except OSError:
            pass
        return saved_key
    except OSError as exc:
        print("WARNING: Could not persist the session key; using a temporary key.", exc)
        return secrets.token_urlsafe(48)

app.secret_key = load_secret_key()

DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "panel.db")

SMTP_USER = os.environ.get("SMTP_USER", "yadhbhardwaj000888555@gmail.com").strip()
SMTP_PASSWORD = os.environ.get("SMTP_APP_PASSWORD", "").replace(" ", "")
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "yadhbhardwaj000888555@gmail.com").strip().lower()
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin").strip()
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")

SUPPORT_EMAIL = os.environ.get("SUPPORT_EMAIL", "phiislive08@gmail.com").strip().lower()

# Default passkey set to PANDITVIP
RESET_PASSKEY_DEFAULT = os.environ.get("RESET_PASSKEY", "PANDITVIP").strip()

# ---------------- PAYMENT PLANS ----------------
PLANS = {
    1:  {"price": 99,  "label": "1 Day",   "desc": "Quick trial access"},
    2:  {"price": 150, "label": "2 Days",  "desc": "Short access pass"},
    7:  {"price": 299, "label": "7 Days",  "desc": "Weekly plan"},
    30: {"price": 799, "label": "30 Days", "desc": "Monthly - Best value", "hot": True},
}

def plan_price(days):
    return PLANS.get(days, {}).get("price", 0)

def plan_label(days):
    return PLANS.get(days, {}).get("label", f"{days} Days")

# ---------------- UPI HELPERS ----------------

def make_upi_uri(upi_id, payee_name, amount, note=""):
    params = {"pa": upi_id, "pn": payee_name, "am": f"{amount:.2f}", "cu": "INR"}
    if note:
        params["tn"] = note
    query = "&".join(f"{k}={quote(str(v), safe='')}" for k, v in params.items())
    return f"upi://pay?{query}"

def make_qr_url(data, size=300):
    return f"https://quickchart.io/qr?size={size}&ecLevel=M&text={quote(data, safe='')}"

def app_pay_links(upi_uri):
    query = upi_uri.split("?", 1)[1] if "?" in upi_uri else ""
    return {
        "gpay":    f"tez://upi/pay?{query}",
        "phonepe": f"phonepe://pay?{query}",
        "paytm":   f"paytmmp://pay?{query}",
        "famapp":  upi_uri,
        "navi":    upi_uri,
        "any":     upi_uri,
    }

if not ADMIN_PASSWORD:
    ADMIN_PASSWORD = getpass("Choose Admin Login Password: ")
if len(ADMIN_PASSWORD) < 10:
    raise RuntimeError("Admin password must be at least 10 characters long.")

if not SMTP_PASSWORD:
    logging.info("SMTP_APP_PASSWORD not set. Email OTP disabled (legacy only).")

# ---------------- DATABASE ----------------

def now():
    return datetime.now(timezone.utc)

def iso(value):
    return value.isoformat()

def connect():
    db = sqlite3.connect(DB)
    db.row_factory = sqlite3.Row
    return db

def get_setting(key, default=""):
    with connect() as db:
        row = db.execute(
            "SELECT setting_value FROM panel_settings WHERE setting_key=?",
            (key,)
        ).fetchone()
    return row["setting_value"] if row else default

def set_setting(key, value):
    with connect() as db:
        db.execute("""
            INSERT INTO panel_settings(setting_key, setting_value)
            VALUES(?,?)
            ON CONFLICT(setting_key)
            DO UPDATE SET setting_value=excluded.setting_value
        """, (key, value))

def init_db():
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            api_token TEXT UNIQUE NOT NULL,
            plan_until TEXT,
            blocked INTEGER DEFAULT 0,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS payments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            reference TEXT NOT NULL,
            plan_days INTEGER NOT NULL,
            status TEXT DEFAULT 'pending',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS licenses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            license_key TEXT UNIQUE NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            status TEXT DEFAULT 'active'
        );
        CREATE TABLE IF NOT EXISTS panel_settings (
            setting_key TEXT PRIMARY KEY,
            setting_value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS otp_challenges (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            purpose TEXT NOT NULL,
            email TEXT NOT NULL,
            username TEXT,
            password_hash TEXT,
            user_id INTEGER,
            otp_hash TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            sent_at TEXT NOT NULL,
            attempts INTEGER DEFAULT 0
        );
        """)

        user_columns = {row["name"] for row in db.execute("PRAGMA table_info(users)")}
        if "email_verified" not in user_columns:
            db.execute("ALTER TABLE users ADD COLUMN email_verified INTEGER DEFAULT 0")

        payment_columns = {row["name"] for row in db.execute("PRAGMA table_info(payments)")}
        if "amount" not in payment_columns:
            db.execute("ALTER TABLE payments ADD COLUMN amount INTEGER DEFAULT 0")

        # Force passkey to PANDITVIP if not set
        if not get_setting("reset_passkey", ""):
            set_setting("reset_passkey", RESET_PASSKEY_DEFAULT)

        admin_by_username = db.execute(
            "SELECT id, email FROM users WHERE username=?", (ADMIN_USERNAME,)
        ).fetchone()
        admin_by_email = db.execute(
            "SELECT id, username FROM users WHERE email=?", (ADMIN_EMAIL,)
        ).fetchone()

        if (admin_by_username and admin_by_email
                and admin_by_username["id"] != admin_by_email["id"]):
            raise RuntimeError(
                "ADMIN_EMAIL is already assigned to a different account "
                "than ADMIN_USERNAME."
            )

        password_hash = generate_password_hash(ADMIN_PASSWORD)

        if admin_by_username:
            db.execute("""
                UPDATE users SET email=?, password=?, email_verified=1, blocked=0
                WHERE id=?
            """, (ADMIN_EMAIL, password_hash, admin_by_username["id"]))
        elif admin_by_email:
            db.execute("""
                UPDATE users SET username=?, password=?, email_verified=1, blocked=0
                WHERE id=?
            """, (ADMIN_USERNAME, password_hash, admin_by_email["id"]))
        else:
            db.execute("""
                INSERT INTO users
                (username,email,password,api_token,created_at,email_verified)
                VALUES(?,?,?,?,?,1)
            """, (
                ADMIN_USERNAME, ADMIN_EMAIL, password_hash,
                secrets.token_urlsafe(32), iso(now())
            ))

init_db()

# ---------------- SECURITY ----------------

def csrf():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]

def valid_csrf():
    return hmac.compare_digest(session.get("csrf", ""), request.form.get("csrf", ""))

def current_user():
    uid = session.get("uid")
    if not uid:
        return None
    with connect() as db:
        return db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user or user["blocked"] or not user["email_verified"]:
            session.clear()
            return redirect("/login")
        return fn(*args, **kwargs)
    return wrapper

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user or user["username"] != ADMIN_USERNAME:
            return "Admin access required", 403
        return fn(*args, **kwargs)
    return wrapper

def paid(user):
    if not user or not user["plan_until"]:
        return False
    return datetime.fromisoformat(user["plan_until"]) > now()

def otp_digest(code):
    return hmac.new(app.secret_key.encode(), code.encode(), hashlib.sha256).hexdigest()

# ---------------- EMAIL OTP (legacy only) ----------------

def send_otp(email, code, purpose):
    if not SMTP_PASSWORD:
        raise RuntimeError(f"SMTP_APP_PASSWORD is not set. Contact support: {SUPPORT_EMAIL}")
    msg = EmailMessage()
    msg["Subject"] = "Verify your Loader Panel account"
    msg["From"] = SMTP_USER
    msg["To"] = email
    msg.set_content(
        f"Hello,\n\nYour verification OTP is:\n\n{code}\n\n"
        f"Expires in 5 minutes.\n\nSupport: {SUPPORT_EMAIL}\n"
    )
    with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as server:
        server.starttls()
        server.login(SMTP_USER, SMTP_PASSWORD)
        server.send_message(msg)

def create_otp(purpose, email, username=None, password_hash=None, user_id=None):
    code = f"{secrets.randbelow(1000000):06d}"
    send_otp(email, code, purpose)
    with connect() as db:
        db.execute("DELETE FROM otp_challenges WHERE email=? AND purpose=?", (email, purpose))
        db.execute("""
            INSERT INTO otp_challenges
            (purpose,email,username,password_hash,user_id,
             otp_hash,expires_at,sent_at,attempts)
            VALUES(?,?,?,?,?,?,?,?,0)
        """, (
            purpose, email, username, password_hash, user_id,
            otp_digest(code), iso(now() + timedelta(minutes=5)), iso(now())
        ))

# ---------------- PAGE DESIGN ----------------

STYLE = """
<style>
*{box-sizing:border-box}
body{background:#080d12;color:#edf5f2;font-family:Arial,sans-serif;margin:0;padding:18px}
main{max-width:900px;margin:auto}
h1{color:#55ff9a;text-align:center}
.card{background:#141e28;border:1px solid #2b3b49;border-radius:13px;padding:18px;margin:15px 0}
input,select,button{width:100%;padding:13px;margin:7px 0;border:0;border-radius:8px;font-size:15px}
input,select{background:#263542;color:white}
button{background:#22cb7b;color:#06130c;font-weight:bold;cursor:pointer}
button:hover{opacity:.9}
.red{background:#c84d4d;color:white}
.gray{background:#354959;color:white}
a{color:#55ff9a}
small{color:#a8bac5}
.key{overflow-wrap:anywhere;color:#55ff9a}
table{width:100%;border-collapse:collapse}
td,th{padding:9px;border-bottom:1px solid #34414c;text-align:left;font-size:13px}
.scroll{overflow-x:auto}
.error{color:#ff7777}
.success{color:#22cb7b}

.steps{display:flex;justify-content:center;gap:8px;margin:14px 0;flex-wrap:wrap}
.step{background:#1a2735;border:1px solid #2b3b49;padding:8px 14px;border-radius:20px;font-size:12px;color:#a8bac5}
.step.active{background:#22cb7b;color:#06130c;font-weight:bold;border-color:#22cb7b}
.step.done{background:#16a35e;color:#fff;border-color:#16a35e}

.plans{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:14px;margin:15px 0}
.plan-card{position:relative;background:#1a2735;border:1px solid #2b3b49;border-radius:12px;padding:16px;text-align:center}
.plan-card h3{margin:4px 0;color:#55ff9a;font-size:16px}
.plan-card .price{font-size:28px;font-weight:bold;color:#fff;margin:10px 0 4px}
.plan-card small{display:block;margin-bottom:12px;font-size:12px}
.plan-card.hot{border-color:#22cb7b;box-shadow:0 0 0 1px #22cb7b inset}
.plan-card.hot::after{content:"BEST";position:absolute;top:-9px;left:50%;transform:translateX(-50%);background:#22cb7b;color:#06130c;font-size:10px;font-weight:bold;padding:3px 10px;border-radius:8px}

.pay-btn{display:block;background:#22cb7b;color:#06130c;font-weight:bold;padding:12px 18px;border-radius:8px;text-decoration:none;margin-top:10px;text-align:center}
.sub-info{background:#0e1620;border:1px solid #2b3b49;border-radius:8px;padding:10px;margin:8px 0;font-size:14px}
.sub-info b{color:#55ff9a}

.app-grid{display:grid;grid-template-columns:repeat(2,1fr);gap:10px;margin:12px 0}
.app-btn{display:block;padding:14px;border-radius:10px;text-align:center;text-decoration:none;font-weight:bold;color:#fff;font-size:14px;transition:opacity .15s}
.app-btn:hover{opacity:.85}
.app-btn.gpay{background:#4285F4}
.app-btn.phonepe{background:#5f259f}
.app-btn.paytm{background:#00baf2}
.app-btn.famapp{background:#ffcc00;color:#000}
.app-btn.navi{background:#ff4f4f}
.app-btn.any{background:#22cb7b;color:#06130c;grid-column:1/-1}

.qr-wrap{text-align:center;margin:12px 0}
.qr-wrap img{background:#fff;padding:10px;border-radius:14px;display:inline-block}
.qr-info{text-align:center;background:#0e1620;border-radius:8px;padding:10px;margin-top:10px}
.qr-info div{margin:4px 0;font-size:13px}

.footer{text-align:center;margin:22px 0 10px;padding:14px;
border-top:1px solid #2b3b49;font-size:13px;color:#a8bac5}
.footer a{color:#55ff9a;font-weight:bold}
.support-box{background:#0e1620;border:1px solid #2b3b49;border-radius:10px;
padding:12px;margin:10px 0;font-size:13px;text-align:center}
.support-box a{font-weight:bold}
.passkey-box{background:#1a2735;border:2px dashed #22cb7b;border-radius:10px;
padding:14px;margin:12px 0;text-align:center}
.passkey-box .big{font-size:22px;font-weight:bold;color:#55ff9a;
letter-spacing:2px;font-family:monospace;margin:8px 0}
</style>
"""

def page(title, content, **data):
    return render_template_string("""
    <!doctype html><html><head>
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>{{title}}</title>{{style|safe}}
    </head><body><main>
    <h1>⚡ MULTI LOADER PANEL</h1>
    """ + content + """
    <div class="footer">
    Need help? Contact support:
    <a href="mailto:{{support_email}}">{{support_email}}</a>
    </div>
    </main></body></html>
    """, title=title, style=STYLE, support_email=SUPPORT_EMAIL, **data)

def reset_steps(active):
    steps = [
        ("1. Email", "forgot-password"),
        ("2. Passkey", "verify-passkey"),
        ("3. New Password", "set-new-password"),
    ]
    order = {"forgot-password": 0, "verify-passkey": 1, "set-new-password": 2}
    current = order.get(active, -1)
    html = '<div class="steps">'
    for i, (label, _) in enumerate(steps):
        cls = "step"
        if i < current:
            cls += " done"
        elif i == current:
            cls += " active"
        html += f'<div class="{cls}">{label}</div>'
    html += '</div>'
    return html

# ---------------- REGISTRATION ----------------

@app.route("/")
def index():
    return redirect("/dashboard" if session.get("uid") else "/login")

@app.route("/register", methods=["GET", "POST"])
def register():
    error = ""
    if request.method == "POST":
        if not valid_csrf():
            return "Invalid request", 400
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not re.fullmatch(r"[A-Za-z0-9_]{3,24}", username):
            error = "Username must be 3-24 letters, numbers or underscores."
        elif not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            error = "Enter a valid Gmail address."
        elif not email.endswith("@gmail.com"):
            error = "Please use a Gmail address."
        elif len(password) < 10:
            error = "Password must be at least 10 characters."
        else:
            try:
                with connect() as db:
                    existing = db.execute(
                        "SELECT id FROM users WHERE username=? OR email=?",
                        (username, email)
                    ).fetchone()
                    if existing:
                        error = "Username or email already registered."
                    else:
                        cursor = db.execute("""
                            INSERT INTO users
                            (username,email,password,api_token,created_at,email_verified)
                            VALUES(?,?,?,?,?,1)
                        """, (
                            username, email, generate_password_hash(password),
                            secrets.token_urlsafe(32), iso(now())
                        ))
                        new_uid = cursor.lastrowid
                if not error:
                    session.clear()
                    session["uid"] = new_uid
                    return redirect("/dashboard")
            except sqlite3.IntegrityError:
                error = "Username or email already registered."

    return page("Register", """
    <div class="card">
    <h2>Create Account</h2>
    <p class="error">{{error}}</p>
    <form method="post">
    <input type="hidden" name="csrf" value="{{token}}">
    <input name="username" placeholder="Username" required>
    <input name="email" type="email" placeholder="Your Gmail address" required>
    <input name="password" type="password" placeholder="Create password (10+ characters)" required>
    <button>REGISTER</button>
    </form>
    <p><a href="/login">Already registered? Login</a></p>
    </div>
    <div class="support-box">
    Need help? Contact us at
    <a href="mailto:{{support_email}}">{{support_email}}</a>
    </div>
    """, error=error, token=csrf())

# ---------------- LOGIN (USERNAME OR GMAIL) ----------------

@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    success = ""
    if request.args.get("reset") == "1":
        success = "✅ Password reset successful. Login with your new password."

    if request.method == "POST":
        if not valid_csrf():
            return "Invalid request", 400
            
        identifier = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        
        with connect() as db:
            # Check if user entered an email (contains @) or a username
            if "@" in identifier:
                user = db.execute("SELECT * FROM users WHERE email=?", (identifier.lower(),)).fetchone()
            else:
                user = db.execute("SELECT * FROM users WHERE username=?", (identifier,)).fetchone()

        if not user or user["blocked"] or not check_password_hash(user["password"], password):
            error = "Invalid username/email or password."
        elif not user["email_verified"]:
            try:
                create_otp("existing", user["email"], user_id=user["id"])
                session.clear()
                session["pending_email"] = user["email"]
                session["pending_purpose"] = "existing"
                return redirect("/verify-otp")
            except Exception:
                error = "Email verification unavailable. Contact support."
        else:
            session.clear()
            session["uid"] = user["id"]
            return redirect("/dashboard")

    return page("Login", """
    <div class="card">
    <h2>User Login</h2>
    {% if success %}<p class="success">{{success}}</p>{% endif %}
    <p class="error">{{error}}</p>
    <form method="post">
    <input type="hidden" name="csrf" value="{{token}}">
    <input name="username" placeholder="Username or Gmail" required>
    <input name="password" type="password" placeholder="Password" required>
    <button>LOGIN</button>
    </form>
    <p>
    <a href="/register">Create new account</a>
    &nbsp;|&nbsp;
    <a href="/forgot-password">Forgot password?</a>
    </p>
    </div>
    <div class="support-box">
    Need help? Contact us at
    <a href="mailto:{{support_email}}">{{support_email}}</a>
    </div>
    """, error=error, success=success, token=csrf())

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")

# ---------------- 3-STEP PASSWORD RESET ----------------

@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    error = ""
    if request.method == "POST":
        if not valid_csrf():
            return "Invalid request", 400

        email = request.form.get("email", "").strip().lower()

        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            error = "Enter a valid email address."
        else:
            with connect() as db:
                user = db.execute(
                    "SELECT id FROM users WHERE email=? AND blocked=0",
                    (email,)
                ).fetchone()

            if not user:
                error = "No account found with this email address."
            else:
                csrf_token = session.get("csrf")
                session.clear()
                if csrf_token:
                    session["csrf"] = csrf_token
                session["reset_email"] = email
                session["reset_step"] = 1
                return redirect("/verify-passkey")

    return page("Forgot Password", reset_steps("forgot-password") + """
    <div class="card">
    <h2>Step 1 — Enter Registered Email</h2>
    <p>Enter the Gmail address registered with your account.</p>
    <p class="error">{{error}}</p>
    <form method="post">
    <input type="hidden" name="csrf" value="{{token}}">
    <input name="email" type="email"
           placeholder="Your registered Gmail address" required>
    <button>CONTINUE →</button>
    </form>
    <p><a href="/login">← Back to Login</a></p>
    </div>
    """, error=error, token=csrf())

@app.route("/verify-passkey", methods=["GET", "POST"])
def verify_passkey():
    email = session.get("reset_email")
    if not email:
        return redirect("/forgot-password")

    # Fallback to PANDITVIP if admin hasn't set anything
    reset_passkey = get_setting("reset_passkey", "")
    if not reset_passkey:
        reset_passkey = "PANDITVIP"

    error = ""
    attempts = session.get("passkey_attempts", 0)
    MAX_ATTEMPTS = 5

    if attempts >= MAX_ATTEMPTS:
        return page("Too Many Attempts", reset_steps("verify-passkey") + """
        <div class="card">
        <h2>⚠️ Too Many Attempts</h2>
        <p>You have exceeded the maximum passkey attempts.</p>
        <p>Please contact support for help:</p>
        <p class="key"><b>{{support_email}}</b></p>
        <p><a href="/login">← Back to Login</a></p>
        </div>
        """)

    if request.method == "POST":
        if not valid_csrf():
            return "Invalid request", 400

        entered = request.form.get("passkey", "").strip()

        if not entered:
            error = "Enter the passkey provided by admin."
        elif not hmac.compare_digest(entered, reset_passkey):
            session["passkey_attempts"] = attempts + 1
            remaining = MAX_ATTEMPTS - (attempts + 1)
            error = f"❌ Invalid passkey. {remaining} attempt(s) remaining."
        else:
            session["reset_passkey_ok"] = True
            session["reset_step"] = 2
            return redirect("/set-new-password")

    return page("Verify Passkey", reset_steps("verify-passkey") + """
    <div class="card">
    <h2>Step 2 — Enter Passkey</h2>
    <p>Email: <b>{{email}}</b></p>

    <div class="passkey-box">
        <div>🔑 Enter the passkey given by admin</div>
        <div class="big">••••••••</div>
        <small>Don't have it? Email us at {{support_email}}</small>
    </div>

    <p class="error">{{error}}</p>
    <form method="post" autocomplete="off">
    <input type="hidden" name="csrf" value="{{token}}">
    <input name="passkey" placeholder="Enter passkey (e.g. PANDITVIP)"
           required minlength="4" maxlength="64"
           autocomplete="off" autocorrect="off" spellcheck="false">
    <button>VERIFY PASSKEY →</button>
    </form>
    <p><a href="/forgot-password">← Change email</a></p>
    </div>

    <div class="support-box">
    Need the passkey? Email:
    <a href="mailto:{{support_email}}?subject=Password%20Reset%20Passkey%20Request">
    {{support_email}}
    </a>
    </div>
    """, email=email, error=error, token=csrf())

@app.route("/set-new-password", methods=["GET", "POST"])
def set_new_password():
    email = session.get("reset_email")
    passkey_ok = session.get("reset_passkey_ok", False)

    if not email:
        return redirect("/forgot-password")
    if not passkey_ok:
        return redirect("/verify-passkey")

    error = ""

    if request.method == "POST":
        if not valid_csrf():
            return "Invalid request", 400

        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")

        if len(password) < 10:
            error = "New password must be at least 10 characters."
        elif password != confirm:
            error = "Passwords do not match."
        else:
            with connect() as db:
                db.execute(
                    "UPDATE users SET password=? WHERE email=?",
                    (generate_password_hash(password), email)
                )
            session.clear()
            return redirect("/login?reset=1")

    return page("Set New Password", reset_steps("set-new-password") + """
    <div class="card">
    <h2>Step 3 — Set New Password</h2>
    <p>Email: <b>{{email}}</b></p>
    <p class="success">✅ Passkey verified</p>
    <p class="error">{{error}}</p>
    <form method="post" autocomplete="off">
    <input type="hidden" name="csrf" value="{{token}}">
    <input name="password" type="password"
           placeholder="New password (10+ characters)"
           required minlength="10" autocomplete="new-password">
    <input name="confirm" type="password"
           placeholder="Confirm new password"
           required minlength="10" autocomplete="new-password">
    <button>RESET PASSWORD ✅</button>
    </form>
    <p><a href="/forgot-password">← Start over</a></p>
    </div>
    """, email=email, error=error, token=csrf())

# ---------------- OTP (legacy unverified accounts) ----------------

@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    email = session.get("pending_email")
    purpose = session.get("pending_purpose")
    if not email or purpose not in ("register", "existing"):
        return redirect("/login")
    error = ""
    if request.method == "POST":
        if not valid_csrf():
            return "Invalid request", 400
        code = request.form.get("otp", "").strip()
        if not re.fullmatch(r"[0-9]{6}", code):
            error = "Enter a valid 6-digit OTP."
        else:
            with connect() as db:
                challenge = db.execute(
                    "SELECT * FROM otp_challenges WHERE email=? AND purpose=?",
                    (email, purpose)
                ).fetchone()
                if not challenge:
                    error = "OTP not found."
                elif challenge["attempts"] >= 5:
                    error = "Maximum attempts reached."
                elif datetime.fromisoformat(challenge["expires_at"]) <= now():
                    error = "OTP expired."
                elif not hmac.compare_digest(challenge["otp_hash"], otp_digest(code)):
                    db.execute("UPDATE otp_challenges SET attempts=attempts+1 WHERE id=?",
                               (challenge["id"],))
                    error = "Incorrect OTP."
                else:
                    if purpose == "register":
                        try:
                            db.execute("""
                                INSERT INTO users
                                (username,email,password,api_token,created_at,email_verified)
                                VALUES(?,?,?,?,?,1)
                            """, (challenge["username"], challenge["email"],
                                  challenge["password_hash"],
                                  secrets.token_urlsafe(32), iso(now())))
                        except sqlite3.IntegrityError:
                            error = "Username or email already exists."
                    else:
                        db.execute("UPDATE users SET email_verified=1 WHERE id=?",
                                   (challenge["user_id"],))
                    if not error:
                        db.execute("DELETE FROM otp_challenges WHERE email=? AND purpose=?",
                                   (email, purpose))
                        if purpose == "existing":
                            session.clear()
                            session["uid"] = challenge["user_id"]
                            return redirect("/dashboard")
                        session.clear()
                        return redirect("/login")

    return page("Verify Email", """
    <div class="card">
    <h2>Gmail OTP Verification</h2>
    <p>OTP sent to: {{email}}</p>
    <p class="error">{{error}}</p>
    <form method="post">
    <input type="hidden" name="csrf" value="{{token}}">
    <input name="otp" inputmode="numeric" maxlength="6"
    pattern="[0-9]{6}" placeholder="Enter 6 Digit OTP" required>
    <button>VERIFY EMAIL</button>
    </form>
    </div>
    """, email=email, error=error, token=csrf())

@app.route("/resend-otp", methods=["POST"])
def resend_otp():
    if not valid_csrf():
        return "Invalid request", 400
    email = session.get("pending_email")
    purpose = session.get("pending_purpose")
    if not email or purpose not in ("register", "existing"):
        return redirect("/login")
    with connect() as db:
        challenge = db.execute(
            "SELECT * FROM otp_challenges WHERE email=? AND purpose=?",
            (email, purpose)
        ).fetchone()
        if not challenge:
            return redirect("/login")
        elapsed = (now() - datetime.fromisoformat(challenge["sent_at"])).total_seconds()
        if elapsed < 60:
            return "Please wait before requesting another OTP.", 429
        username = challenge["username"] if purpose == "register" else None
        password_hash = challenge["password_hash"] if purpose == "register" else None
        user_id = challenge["user_id"] if purpose == "existing" else None
    try:
        create_otp(purpose, email, username, password_hash, user_id)
    except Exception:
        return "Email delivery failed.", 503
    return redirect("/verify-otp")

# ---------------- PRICING ----------------

@app.route("/pricing")
@login_required
def pricing():
    receiving_upi_id = get_setting("receiving_upi_id", "")
    return page("Pricing", """
    <div class="card">
    <h2>💳 Choose Your Plan</h2>
    <p>Click <b>PAY</b> on any plan to open QR code and UPI app payment options.</p>
    {% if receiving_upi_id %}
    <p>Receiving UPI: <b class="key">{{upi}}</b></p>
    {% else %}
    <p class="error">⚠️ Payment UPI not configured by admin yet.</p>
    {% endif %}
    </div>

    <div class="plans">
    {% for days, plan in plans.items() %}
    <div class="plan-card {% if plan.hot %}hot{% endif %}">
        <h3>{{ plan.label }}</h3>
        <div class="price">₹{{ plan.price }}</div>
        <small>{{ plan.desc }}</small>
        {% if receiving_upi_id %}
        <a href="/pay/{{ days }}" class="pay-btn">PAY ₹{{ plan.price }}</a>
        {% else %}
        <small style="color:#ff7777">Unavailable</small>
        {% endif %}
    </div>
    {% endfor %}
    </div>

    <div class="card"><p><a href="/dashboard">← Back to Dashboard</a></p></div>
    """, plans=PLANS, receiving_upi_id=receiving_upi_id,
         upi=receiving_upi_id, token=csrf())

# ---------------- PAYMENT PAGE ----------------

@app.route("/pay/<int:days>")
@login_required
def pay_plan(days):
    if days not in PLANS:
        return "Invalid plan", 404

    plan = PLANS[days]
    upi_id = get_setting("receiving_upi_id", "")
    if not upi_id:
        return page("Payment Not Configured", """
        <div class="card">
        <h2>⚠️ Payment Not Configured</h2>
        <p>Admin has not set a receiving UPI ID yet. Please contact support:</p>
        <p class="key"><b>{{support_email}}</b></p>
        <a href="/pricing">← Back to plans</a>
        </div>
        """)

    payee_name = get_setting("receiving_payee_name", "") or "Loader Panel"
    note = f"Loader Panel {plan['label']} Plan"
    upi_uri = make_upi_uri(upi_id, payee_name, plan["price"], note)
    qr_url = make_qr_url(upi_uri, 300)
    links = app_pay_links(upi_uri)

    return page("Pay " + plan["label"], """
    <div class="card">
    <h2>{{ plan.label }} Plan — ₹{{ plan.price }}</h2>
    <p>{{ plan.desc }}</p>
    </div>

    <div class="card">
    <h2>Step 1 — Scan QR & Pay ₹{{ plan.price }}</h2>
    <p>Open <b>any UPI app</b> (Google Pay, PhonePe, Paytm, FamPay, Navi, BHIM…) and scan:</p>
    <div class="qr-wrap">
        <img src="{{ qr_url }}" alt="UPI QR" width="260" height="260"
             onerror="this.style.display='none';document.getElementById('qr-fail').style.display='block';">
        <p id="qr-fail" style="display:none;color:#ff7777">
        QR could not load. Please use the app buttons below.
        </p>
        <div class="qr-info">
            <div>UPI ID: <b class="key">{{ upi_id }}</b></div>
            <div>Payee: <b>{{ payee_name }}</b></div>
            <div>Amount: <b>₹{{ plan.price }}</b></div>
        </div>
    </div>
    </div>

    <div class="card">
    <h2>Or tap your app (mobile only)</h2>
    <div class="app-grid">
        <a href="{{ links.gpay }}" class="app-btn gpay">Google Pay</a>
        <a href="{{ links.phonepe }}" class="app-btn phonepe">PhonePe</a>
        <a href="{{ links.paytm }}" class="app-btn paytm">Paytm</a>
        <a href="{{ links.famapp }}" class="app-btn famapp">FamPay</a>
        <a href="{{ links.navi }}" class="app-btn navi">Navi</a>
        <a href="{{ links.any }}" class="app-btn any">📱 Any UPI App</a>
    </div>
    <small>Deep links phone browser me hi kaam karte hain. Desktop pe QR scan karo.</small>
    </div>

    <div class="card">
    <h2>Step 2 — Submit UTR / Reference</h2>
    <p>After payment, copy the <b>UTR / Transaction ID</b> from your UPI app and submit below.</p>
    <form method="post" action="/request-payment">
        <input type="hidden" name="csrf" value="{{token}}">
        <input type="hidden" name="days" value="{{ days }}">
        <input name="reference" placeholder="UTR / Transaction ID" required
               minlength="5" maxlength="100">
        <button>SUBMIT PAYMENT — ₹{{ plan.price }}</button>
    </form>
    <small>Admin manually verify karke aapka plan activate karega.</small>
    </div>

    <div class="card"><p><a href="/pricing">← Back to plans</a></p></div>
    """, plan=plan, days=days, upi_uri=upi_uri, qr_url=qr_url,
         links=links, token=csrf(), upi_id=upi_id, payee_name=payee_name)

# ---------------- DASHBOARD ----------------

@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    is_admin = user["username"] == ADMIN_USERNAME

    with connect() as db:
        keys = db.execute(
            "SELECT * FROM licenses WHERE user_id=? ORDER BY id DESC",
            (user["id"],)
        ).fetchall()
        payments = db.execute(
            "SELECT * FROM payments WHERE user_id=? ORDER BY id DESC LIMIT 10",
            (user["id"],)
        ).fetchall()

    receiving_upi_id = get_setting("receiving_upi_id", "")
    receiving_payee_name = get_setting("receiving_payee_name", "") or "Loader Panel"
    reset_passkey = get_setting("reset_passkey", "PANDITVIP") if is_admin else ""

    active = sum(
        1 for k in keys
        if k["status"] == "active"
        and datetime.fromisoformat(k["expires_at"]) > now()
    )

    days_left = 0
    if paid(user):
        days_left = (datetime.fromisoformat(user["plan_until"]) - now()).days

    return page("Dashboard", """
    <div class="card">
    <h2>Welcome, {{user.username}}</h2>
    <p>Email: {{user.email}}</p>
    <div class="sub-info">
    Subscription: <b>{{'ACTIVE' if is_paid else 'INACTIVE'}}</b>
    {% if is_paid and days_left > 0 %} &nbsp;|&nbsp; Days left: <b>{{days_left}}</b>{% endif %}
    </div>
    <p>Expiry: {{user.plan_until or 'No subscription'}}</p>
    <p>Total Keys: {{keys|length}} | Active: {{active}}</p>
    <p><a href="/pricing">💳 View Pricing Plans</a></p>
    <a href="/logout">Logout</a>
    {% if is_admin %}<p><a href="/admin">🛡️ Open Admin Panel</a></p>{% endif %}
    </div>

    <div class="card">
    <h2>Buy / Extend Subscription</h2>
    <div class="plans">
    {% for days, plan in plans.items() %}
    <div class="plan-card {% if plan.hot %}hot{% endif %}">
        <h3>{{ plan.label }}</h3>
        <div class="price">₹{{ plan.price }}</div>
        <small>{{ plan.desc }}</small>
        {% if receiving_upi_id %}
        <a href="/pay/{{ days }}" class="pay-btn">PAY ₹{{ plan.price }}</a>
        {% else %}
        <small style="color:#ff7777">Ask admin to set UPI</small>
        {% endif %}
    </div>
    {% endfor %}
    </div>
    </div>

    <div class="card">
    <h2>Generate License Key</h2>
    {% if is_paid %}
    <form method="post" action="/generate">
    <input type="hidden" name="csrf" value="{{token}}">
    <select name="days">
    <option value="1">1 Day</option>
    <option value="2">2 Days</option>
    <option value="7">7 Days</option>
    <option value="30">30 Days</option>
    </select>
    <button>GENERATE RANDOM KEY</button>
    </form>
    {% else %}<p>Active paid subscription required.</p>{% endif %}
    </div>

    <div class="card">
    <h2>Your API Token</h2>
    <p class="key">{{user.api_token}}</p>
    <small>Keep this token private.</small>
    </div>

    <div class="card"><h2>Your License Keys</h2>
    <div class="scroll"><table>
    <tr><th>Key</th><th>Expiry</th><th>Status</th></tr>
    {% for k in keys %}
    <tr><td class="key">{{k.license_key}}</td>
    <td>{{k.expires_at[:10]}}</td><td>{{k.status}}</td></tr>
    {% endfor %}
    </table></div></div>

    {% if is_admin %}
    <div class="card">
    <h2>Payment Receiving UPI (Admin Only)</h2>
    <form method="post" action="/admin/payment-settings">
    <input type="hidden" name="csrf" value="{{token}}">
    <input name="receiving_upi_id" value="{{receiving_upi_id}}"
           placeholder="example@upi" maxlength="100">
    <input name="receiving_payee_name" value="{{receiving_payee_name}}"
           placeholder="Payee name (shown in UPI apps)" maxlength="60">
    <button>SAVE PAYMENT SETTINGS</button>
    </form>
    {% if receiving_upi_id %}
    <p>Current UPI ID: <b class="key">{{receiving_upi_id}}</b></p>
    <p>Current Payee Name: <b>{{receiving_payee_name}}</b></p>
    {% endif %}
    </div>

    <div class="card">
    <h2>🔑 Password Reset Passkey (Admin Only)</h2>
    <p>Users who forget password must enter this passkey in step 2. Share only with verified users who contact support.</p>
    <form method="post" action="/admin/reset-passkey">
    <input type="hidden" name="csrf" value="{{token}}">
    <input name="reset_passkey" value="{{reset_passkey}}"
           placeholder="e.g. PANDITVIP" minlength="4" maxlength="64">
    <button>SAVE PASSKEY</button>
    </form>
    {% if reset_passkey %}
    <div class="passkey-box">
        <div>Current Passkey</div>
        <div class="big">{{reset_passkey}}</div>
        <small>⚠️ Share only with verified users.</small>
    </div>
    {% endif %}
    </div>
    {% endif %}

    <div class="card"><h2>Your Payment Requests</h2>
    <div class="scroll"><table>
    <tr><th>Plan</th><th>Amount</th><th>Reference</th><th>Status</th></tr>
    {% for p in payments %}
    <tr>
    <td>{{p.plan_days}} days</td>
    <td>₹{{p.amount if p.amount else plan_price(p.plan_days)}}</td>
    <td>{{p.reference}}</td><td>{{p.status}}</td>
    </tr>
    {% else %}<tr><td colspan="4">No payment requests.</td></tr>{% endfor %}
    </table></div>
    </div>

    <div class="support-box">
    ❓ Account or payment issue? Contact support:
    <a href="mailto:{{support_email}}">{{support_email}}</a>
    </div>
    """, user=user, keys=keys, active=active,
       is_paid=(paid(user) or is_admin),
       payments=payments, token=csrf(),
       receiving_upi_id=receiving_upi_id,
       receiving_payee_name=receiving_payee_name,
       reset_passkey=reset_passkey,
       is_admin=is_admin, days_left=days_left,
       plans=PLANS, plan_price=plan_price)

@app.route("/request-payment", methods=["POST"])
@login_required
def request_payment():
    if not valid_csrf():
        return "Invalid request", 400
    try:
        days = int(request.form.get("days", "0"))
    except ValueError:
        return "Invalid plan", 400
    if days not in PLANS:
        return "Invalid plan", 400
    reference = request.form.get("reference", "").strip()
    if not 5 <= len(reference) <= 100:
        return "Payment reference must be 5-100 characters", 400
    amount = plan_price(days)
    with connect() as db:
        db.execute("""
            INSERT INTO payments (user_id,reference,plan_days,amount,created_at)
            VALUES(?,?,?,?,?)
        """, (current_user()["id"], reference, days, amount, iso(now())))
    return redirect("/dashboard")

# ---------------- LICENSE ----------------

def make_license():
    alphabet = string.ascii_uppercase + string.digits
    return "LIC-" + "-".join(
        "".join(secrets.choice(alphabet) for _ in range(4))
        for _ in range(3)
    )

@app.route("/generate", methods=["POST"])
@login_required
def generate():
    if not valid_csrf():
        return "Invalid request", 400
    user = current_user()
    is_admin_user = user["username"] == ADMIN_USERNAME
    if not is_admin_user and not paid(user):
        return "Active subscription required", 403
    try:
        days = int(request.form.get("days", "0"))
    except ValueError:
        return "Invalid expiry", 400
    if days not in PLANS:
        return "Invalid expiry", 400
    if is_admin_user:
        expiry = now() + timedelta(days=days)
    else:
        expiry = min(now() + timedelta(days=days),
                     datetime.fromisoformat(user["plan_until"]))
        if expiry <= now():
            return "Subscription expired", 403
    with connect() as db:
        while True:
            key = make_license()
            try:
                db.execute("""
                    INSERT INTO licenses (user_id,license_key,created_at,expires_at)
                    VALUES(?,?,?,?)
                """, (user["id"], key, iso(now()), iso(expiry)))
                break
            except sqlite3.IntegrityError:
                continue
    return redirect("/dashboard")

# ---------------- ADMIN PANEL ----------------

@app.route("/admin")
@login_required
@admin_required
def admin():
    with connect() as db:
        users = db.execute("SELECT * FROM users ORDER BY id DESC").fetchall()
        payments = db.execute("""
            SELECT payments.*,users.username
            FROM payments JOIN users ON users.id=payments.user_id
            ORDER BY payments.id DESC
        """).fetchall()

    receiving_upi_id = get_setting("receiving_upi_id", "")
    receiving_payee_name = get_setting("receiving_payee_name", "") or "Loader Panel"
    reset_passkey = get_setting("reset_passkey", "PANDITVIP")

    return page("Admin", """
    <div class="card">
    <h2>Admin Dashboard</h2>
    <p>Registered Users: {{users|length}}</p>
    <a href="/dashboard">User Dashboard</a> &nbsp;|&nbsp;
    <a href="/pricing">Pricing Page</a>
    </div>

    <div class="card">
    <h2>Payment Settings</h2>
    <form method="post" action="/admin/payment-settings">
    <input type="hidden" name="csrf" value="{{token}}">
    <input name="receiving_upi_id" value="{{upi}}"
           placeholder="example@upi" maxlength="100">
    <input name="receiving_payee_name" value="{{payee}}"
           placeholder="Payee name (shown in UPI apps)" maxlength="60">
    <button>SAVE PAYMENT SETTINGS</button>
    </form>
    {% if upi %}
    <p>UPI: <b class="key">{{upi}}</b></p>
    <p>Payee: <b>{{payee}}</b></p>
    <p><a href="/pricing">Test QR & app links →</a></p>
    {% endif %}
    </div>

    <div class="card">
    <h2>🔑 Password Reset Passkey</h2>
    <p>Users must enter this passkey (step 2) to reset their password.
    Share <b>only</b> with verified users who contact support at
    <a href="mailto:{{support_email}}">{{support_email}}</a>.</p>
    <form method="post" action="/admin/reset-passkey">
    <input type="hidden" name="csrf" value="{{token}}">
    <input name="reset_passkey" value="{{reset_passkey}}"
           placeholder="e.g. PANDITVIP" minlength="4" maxlength="64">
    <button>SAVE PASSKEY</button>
    </form>
    {% if reset_passkey %}
    <div class="passkey-box">
        <div>✅ Current Passkey</div>
        <div class="big">{{reset_passkey}}</div>
        <small>⚠️ Changing this invalidates old passkey immediately.</small>
    </div>
    {% endif %}
    </div>

    <div class="card"><h2>Payment Requests</h2>
    <div class="scroll"><table>
    <tr><th>User</th><th>Plan</th><th>Amount</th>
    <th>Reference</th><th>Status</th><th>Action</th></tr>
    {% for p in payments %}
    <tr>
    <td>{{p.username}}</td><td>{{p.plan_days}} days</td>
    <td>₹{{p.amount if p.amount else plan_price(p.plan_days)}}</td>
    <td>{{p.reference}}</td><td>{{p.status}}</td>
    <td>
    {% if p.status == 'pending' %}
    <form method="post" action="/admin/approve/{{p.id}}">
    <input type="hidden" name="csrf" value="{{token}}">
    <button>APPROVE</button></form>
    <form method="post" action="/admin/reject/{{p.id}}">
    <input type="hidden" name="csrf" value="{{token}}">
    <button class="red">REJECT</button></form>
    {% endif %}
    </td></tr>
    {% endfor %}
    </table></div></div>

    <div class="card"><h2>All Users</h2>
    <div class="scroll"><table>
    <tr><th>Username</th><th>Email</th><th>Verified</th>
    <th>Plan</th><th>Blocked</th><th>Action</th></tr>
    {% for u in users %}
    <tr>
    <td>{{u.username}}</td><td>{{u.email}}</td>
    <td>{{u.email_verified}}</td>
    <td>{{u.plan_until or 'None'}}</td><td>{{u.blocked}}</td>
    <td>
    {% if u.username != admin_name %}
    <form method="post" action="/admin/block/{{u.id}}">
    <input type="hidden" name="csrf" value="{{token}}">
    <button class="gray">{{'UNBLOCK' if u.blocked else 'BLOCK'}}</button>
    </form>
    {% endif %}
    </td></tr>
    {% endfor %}
    </table></div></div>

    <div class="support-box">
    Customer support email shown to users:
    <a href="mailto:{{support_email}}">{{support_email}}</a>
    </div>
    """, users=users, payments=payments, token=csrf(),
       admin_name=ADMIN_USERNAME, upi=receiving_upi_id,
       payee=receiving_payee_name, reset_passkey=reset_passkey,
       plan_price=plan_price)

@app.route("/admin/payment-settings", methods=["POST"])
@login_required
@admin_required
def save_payment_settings():
    if not valid_csrf():
        return "Invalid request", 400
    upi_id = request.form.get("receiving_upi_id", "").strip()
    payee_name = request.form.get("receiving_payee_name", "").strip()

    if upi_id and (len(upi_id) > 100 or not re.fullmatch(
        r"[A-Za-z0-9._-]{2,80}@[A-Za-z0-9.-]{2,30}", upi_id
    )):
        return "Enter a valid UPI ID, for example name@bank.", 400

    if payee_name and (len(payee_name) > 60 or not re.fullmatch(
        r"[A-Za-z0-9 ._-]+", payee_name
    )):
        return "Payee name invalid (max 60 chars, letters/numbers/spaces/. - _).", 400

    set_setting("receiving_upi_id", upi_id)
    set_setting("receiving_payee_name", payee_name or "Loader Panel")
    return redirect("/admin")

@app.route("/admin/reset-passkey", methods=["POST"])
@login_required
@admin_required
def save_reset_passkey():
    if not valid_csrf():
        return "Invalid request", 400
    passkey = request.form.get("reset_passkey", "").strip()
    if passkey and not re.fullmatch(r"[A-Za-z0-9_-]{4,64}", passkey):
        return "Passkey must be 4-64 letters, numbers, dash or underscore.", 400
    set_setting("reset_passkey", passkey)
    return redirect("/admin")

@app.route("/admin/approve/<int:pid>", methods=["POST"])
@login_required
@admin_required
def approve(pid):
    if not valid_csrf():
        return "Invalid request", 400
    with connect() as db:
        p = db.execute("SELECT * FROM payments WHERE id=?", (pid,)).fetchone()
        if not p or p["status"] != "pending":
            return "Request not pending", 400
        user = db.execute("SELECT * FROM users WHERE id=?", (p["user_id"],)).fetchone()
        start = now()
        if user["plan_until"]:
            old = datetime.fromisoformat(user["plan_until"])
            if old > start:
                start = old
        end = start + timedelta(days=p["plan_days"])
        db.execute("UPDATE users SET plan_until=? WHERE id=?",
                   (iso(end), p["user_id"]))
        db.execute("UPDATE payments SET status='approved' WHERE id=?", (pid,))
    return redirect("/admin")

@app.route("/admin/reject/<int:pid>", methods=["POST"])
@login_required
@admin_required
def reject(pid):
    if not valid_csrf():
        return "Invalid request", 400
    with connect() as db:
        db.execute("UPDATE payments SET status='rejected' WHERE id=? AND status='pending'",
                   (pid,))
    return redirect("/admin")

@app.route("/admin/block/<int:uid>", methods=["POST"])
@login_required
@admin_required
def block_user(uid):
    if not valid_csrf():
        return "Invalid request", 400
    with connect() as db:
        user = db.execute("SELECT username FROM users WHERE id=?", (uid,)).fetchone()
        if user and user["username"] != ADMIN_USERNAME:
            db.execute("""
                UPDATE users SET blocked=CASE WHEN blocked=1 THEN 0 ELSE 1 END
                WHERE id=?
            """, (uid,))
    return redirect("/admin")

# ---------------- LICENSE VERIFICATION API ----------------

@app.route("/api/verify", methods=["POST"])
def verify():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return jsonify(valid=False, message="API token required"), 401
    token = auth[7:].strip()
    data = request.get_json(silent=True) or {}
    key = str(data.get("key", "")).strip()
    if not token or not key:
        return jsonify(valid=False, message="Missing credentials"), 400
    with connect() as db:
        user = db.execute("SELECT * FROM users WHERE api_token=?", (token,)).fetchone()
        if not user or user["blocked"] or not user["email_verified"]:
            return jsonify(valid=False, message="Invalid account"), 401
        license_record = db.execute("""
            SELECT * FROM licenses WHERE license_key=? AND user_id=?
        """, (key, user["id"])).fetchone()
    if not license_record or license_record["status"] != "active":
        return jsonify(valid=False, message="Invalid license"), 200
    if datetime.fromisoformat(license_record["expires_at"]) <= now():
        return jsonify(valid=False, message="License expired"), 200
    if user["username"] != ADMIN_USERNAME and not paid(user):
        return jsonify(valid=False, message="Subscription inactive"), 200
    return jsonify(valid=True, message="License verified",
                   expires_at=license_record["expires_at"])

# ---------------- START ----------------

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)