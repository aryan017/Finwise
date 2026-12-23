"""
Finwise - Intentionally Vulnerable Banking Web Application
===========================================================

** FOR SECURITY TRAINING ONLY **

This application contains DELIBERATE, UNPATCHED security vulnerabilities. It is a
purpose-built lab target for practising web application penetration testing and for
producing a portfolio penetration-test report.

DO NOT:
  - deploy this on a public/internet-facing host
  - run it on a machine that holds real data
  - reuse any of this code in a real application

Run it ONLY on localhost (127.0.0.1) inside an isolated environment (VM / container /
throwaway box). You have been warned.

Vulnerabilities intentionally present (mapped to the OWASP Top 10 2021):
  A01  Broken Access Control        - IDOR on /api/account/<id> and /api/user/<id>,
                                       admin panel reachable with a forged role claim
  A02  Cryptographic Failures       - passwords stored as unsalted MD5
  A03  Injection                    - SQLi on /login (auth bypass) and /search (UNION),
                                       stored XSS in transfer notes & support messages,
                                       reflected XSS in /search
  A05  Security Misconfiguration    - Flask debug mode (interactive debugger), verbose
                                       errors, missing security headers, default creds
  A07  Identification & Auth Failures - weak JWT secret, 'alg:none' accepted, weak
                                       password policy, token in non-HttpOnly cookie
  A10  Server-Side Request Forgery  - /profile/avatar fetches an attacker-supplied URL

Author: <your name here>   |   Target build: finwise v1.3.0
"""

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import time

import requests
from flask import (
    Flask,
    g,
    make_response,
    redirect,
    request,
    url_for,
)

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(APP_DIR, "finwise.db")

# ---------------------------------------------------------------------------
# VULN (A07 / A02): a short, guessable signing secret that sits in source code.
# 's3cr3t' appears in common wordlists, so the HS256 signature is brute-forceable
# offline in seconds. In a real app this should be a long random value from a
# secrets manager / environment variable.
# ---------------------------------------------------------------------------
JWT_SECRET = "s3cr3t"

app = Flask(__name__)


# ===========================================================================
# Database helpers
# ===========================================================================
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def md5(text):
    # VULN (A02): unsalted MD5 is fast and broken; rainbow tables trivially reverse it.
    return hashlib.md5(text.encode()).hexdigest()


def init_db():
    if os.path.exists(DB_PATH):
        return
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT,          -- unsalted MD5 hash (A02)
            full_name TEXT,
            email TEXT,
            ssn TEXT,               -- sensitive PII, exposed via IDOR
            role TEXT,
            balance INTEGER
        );
        CREATE TABLE transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            counterparty TEXT,
            amount INTEGER,
            note TEXT,              -- rendered unescaped -> stored XSS (A03)
            created_at TEXT
        );
        CREATE TABLE support_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            username TEXT,
            subject TEXT,
            body TEXT,              -- rendered unescaped in admin inbox -> stored XSS
            created_at TEXT
        );
        """
    )
    users = [
        # username, password, full_name, email, ssn, role, balance
        ("admin", md5("admin123"), "Site Administrator", "admin@finwise.local",
         "000-00-0001", "admin", 500000),
        ("alice", md5("Password1!"), "Alice Hamilton", "alice@example.com",
         "078-05-1120", "user", 8450),
        ("bob", md5("hunter2"), "Bob Ferris", "bob@example.com",
         "219-09-9999", "user", 320),
        ("carol", md5("letmein"), "Carol Nwosu", "carol@example.com",
         "457-55-5462", "user", 15200),
    ]
    db.executemany(
        "INSERT INTO users (username,password,full_name,email,ssn,role,balance) "
        "VALUES (?,?,?,?,?,?,?)",
        users,
    )
    txns = [
        (2, "Whole Foods", -62, "groceries", "2026-02-02 09:15"),
        (2, "Payroll Inc", 2400, "February salary", "2026-02-01 00:05"),
        (3, "Steam", -45, "game", "2026-02-03 20:40"),
        (4, "Landlord LLC", -1800, "March rent", "2026-02-28 08:00"),
    ]
    db.executemany(
        "INSERT INTO transactions (user_id,counterparty,amount,note,created_at) "
        "VALUES (?,?,?,?,?)",
        txns,
    )
    db.commit()
    db.close()


# ===========================================================================
# Hand-rolled JWT (deliberately broken)
# ===========================================================================
def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def make_jwt(payload: dict) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    h = _b64url(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{h}.{p}".encode()
    sig = hmac.new(JWT_SECRET.encode(), signing_input, hashlib.sha256).digest()
    return f"{h}.{p}.{_b64url(sig)}"


def verify_jwt(token: str):
    """
    VULN (A07): this verifier trusts the 'alg' value from the (attacker-controlled)
    token header. When alg == 'none' it skips signature verification entirely, so
    anyone can forge a token for any user, including admin. When alg == 'HS256' the
    secret is weak enough to brute-force. Both flaws allow full authentication bypass.
    """
    try:
        h_b64, p_b64, sig_b64 = token.split(".")
        header = json.loads(_b64url_decode(h_b64))
        payload = json.loads(_b64url_decode(p_b64))

        alg = header.get("alg", "")
        if alg == "none":
            # Accepting 'none' means NO signature is required. Game over.
            return payload

        signing_input = f"{h_b64}.{p_b64}".encode()
        expected = hmac.new(JWT_SECRET.encode(), signing_input, hashlib.sha256).digest()
        if hmac.compare_digest(_b64url(expected), sig_b64):
            return payload
        return None
    except Exception:
        return None


def current_user():
    token = request.cookies.get("session_token", "")
    if not token:
        return None
    payload = verify_jwt(token)
    if not payload:
        return None
    return payload  # {'uid':..., 'username':..., 'role':...}


# ===========================================================================
# Minimal HTML shell (kept deliberately simple)
# ===========================================================================
def page(title, body, user=None):
    nav = ""
    if user:
        admin_link = (
            '<a href="/admin">Admin</a>' if user.get("role") == "admin" else ""
        )
        nav = (
            f'<div class="nav"><b>Finwise</b> '
            f'<a href="/dashboard">Dashboard</a> '
            f'<a href="/activity">Activity</a> '
            f'<a href="/transfer">Transfer</a> '
            f'<a href="/search">Search</a> '
            f'<a href="/support">Support</a> '
            f'<a href="/profile">Profile</a> '
            f'{admin_link} '
            f'<a href="/logout">Logout ({user.get("username")})</a></div>'
        )
    else:
        nav = (
            '<div class="nav"><b>Finwise</b> '
            '<a href="/login">Login</a> <a href="/register">Register</a></div>'
        )
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>{title} · Finwise</title>
<style>
 body{{font-family:system-ui,Arial,sans-serif;max-width:860px;margin:0 auto;padding:1rem;color:#1a1f29}}
 .nav{{background:#0b2e4e;color:#fff;padding:.6rem 1rem;border-radius:8px;margin-bottom:1rem}}
 .nav a{{color:#cfe3ff;margin-left:.8rem;text-decoration:none}}
 .card{{border:1px solid #dde3ec;border-radius:10px;padding:1rem 1.25rem;margin:.8rem 0}}
 input,textarea{{width:100%;padding:.5rem;margin:.3rem 0 .8rem;border:1px solid #ccd3df;border-radius:6px}}
 button{{background:#0b6b3a;color:#fff;border:0;padding:.55rem 1rem;border-radius:6px;cursor:pointer}}
 table{{border-collapse:collapse;width:100%}} td,th{{border-bottom:1px solid #eee;padding:.4rem;text-align:left}}
 .bal{{font-size:1.8rem;font-weight:700}}
 .muted{{color:#5a6577;font-size:.9rem}}
</style></head>
<body>{nav}{body}</body></html>"""


# ---------------------------------------------------------------------------
# VULN (A05): no security headers are set anywhere (no CSP, X-Frame-Options,
# X-Content-Type-Options, HSTS, etc.). This makes XSS and clickjacking easier.
# A hardened app would add them in an after_request hook.
# ---------------------------------------------------------------------------


# ===========================================================================
# Public / auth routes
# ===========================================================================
@app.route("/")
def index():
    if current_user():
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        body = """
        <div class="card"><h2>Sign in</h2>
        <form method="post">
          <label>Username</label><input name="username" autofocus>
          <label>Password</label><input name="password" type="password">
          <button>Sign in</button>
        </form>
        <p class="muted">Demo users: alice / bob / carol. Do you know the admin password?</p>
        </div>"""
        return page("Login", body)

    username = request.form.get("username", "")
    password = request.form.get("password", "")
    pw_hash = md5(password)

    # -------------------------------------------------------------------
    # VULN (A03): user input is concatenated straight into the SQL string.
    # Payload  username = admin'--  bypasses the password check entirely.
    # -------------------------------------------------------------------
    query = (
        "SELECT * FROM users WHERE username = '"
        + username
        + "' AND password = '"
        + pw_hash
        + "'"
    )
    db = get_db()
    try:
        row = db.execute(query).fetchone()
    except Exception as e:
        # VULN (A05): verbose DB error leaks the query and schema to the attacker.
        return page("Login error", f"<div class='card'><h3>Database error</h3>"
                    f"<pre>{e}</pre><pre>{query}</pre></div>"), 500

    if not row:
        return page("Login", "<div class='card'>Invalid credentials. "
                    "<a href='/login'>try again</a></div>"), 401

    token = make_jwt(
        {"uid": row["id"], "username": row["username"], "role": row["role"],
         "iat": int(time.time())}
    )
    resp = make_response(redirect(url_for("dashboard")))
    # VULN (A07): token stored in a cookie WITHOUT HttpOnly, so any XSS can read it
    # via document.cookie and hijack the session.
    resp.set_cookie("session_token", token, httponly=False, samesite="Lax")
    return resp


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        body = """
        <div class="card"><h2>Open an account</h2>
        <form method="post">
          <label>Username</label><input name="username">
          <label>Password</label><input name="password" type="password">
          <label>Full name</label><input name="full_name">
          <label>Email</label><input name="email">
          <button>Create account</button>
        </form></div>"""
        return page("Register", body)
    db = get_db()
    # VULN (A07): no password policy at all - any length/complexity accepted.
    try:
        db.execute(
            "INSERT INTO users (username,password,full_name,email,ssn,role,balance) "
            "VALUES (?,?,?,?,?,?,?)",
            (request.form["username"], md5(request.form["password"]),
             request.form.get("full_name", ""), request.form.get("email", ""),
             "000-00-0000", "user", 100),
        )
        db.commit()
    except Exception as e:
        return page("Register", f"<div class='card'>Could not register: <pre>{e}</pre></div>")
    return redirect(url_for("login"))


@app.route("/logout")
def logout():
    resp = make_response(redirect(url_for("login")))
    resp.delete_cookie("session_token")
    return resp


# ===========================================================================
# Authenticated app
# ===========================================================================
@app.route("/dashboard")
def dashboard():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE id = ?", (user["uid"],)).fetchone()
    body = f"""
    <div class="card">
      <div class="muted">Available balance</div>
      <div class="bal">${row['balance']:,}</div>
      <div class="muted">Welcome back, {row['full_name']}</div>
    </div>
    <div class="card">
      <b>Account services</b><br>
      Your customer ID is <code>{user['uid']}</code>. Account details are available at
      <code>/api/account/{user['uid']}</code>.
    </div>"""
    return page("Dashboard", body, user)


@app.route("/activity")
def activity():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    db = get_db()
    rows = db.execute(
        "SELECT * FROM transactions WHERE user_id = ? ORDER BY id DESC",
        (user["uid"],),
    ).fetchall()
    items = ""
    for r in rows:
        # VULN (A03): note is injected into HTML unescaped -> stored XSS fires here
        # for whoever views the recipient's activity feed.
        items += (
            f"<tr><td>{r['created_at']}</td><td>{r['counterparty']}</td>"
            f"<td>${r['amount']:,}</td><td>{r['note']}</td></tr>"
        )
    body = f"""<div class="card"><h2>Recent activity</h2>
      <table><tr><th>Date</th><th>Counterparty</th><th>Amount</th><th>Note</th></tr>
      {items}</table></div>"""
    return page("Activity", body, user)


@app.route("/transfer", methods=["GET", "POST"])
def transfer():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    db = get_db()
    if request.method == "POST":
        to = request.form.get("to", "")
        amount = int(request.form.get("amount", "0") or 0)
        note = request.form.get("note", "")
        recipient = db.execute(
            "SELECT * FROM users WHERE username = ?", (to,)
        ).fetchone()
        if recipient:
            # The note travels with the money and is stored verbatim; it will render
            # unescaped on the recipient's activity feed (stored XSS vector).
            db.execute(
                "INSERT INTO transactions (user_id,counterparty,amount,note,created_at) "
                "VALUES (?,?,?,?,?)",
                (recipient["id"], user["username"], amount, note,
                 time.strftime("%Y-%m-%d %H:%M")),
            )
            db.commit()
        return redirect(url_for("activity"))
    body = """<div class="card"><h2>Send money</h2>
      <form method="post">
        <label>To (username)</label><input name="to" value="alice">
        <label>Amount</label><input name="amount" value="10">
        <label>Note</label><input name="note" value="thanks!">
        <button>Send</button>
      </form></div>"""
    return page("Transfer", body, user)


@app.route("/search")
def search():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    q = request.args.get("q", "")
    db = get_db()
    results_html = ""
    if q:
        # ---------------------------------------------------------------
        # VULN (A03): classic string-concatenation SQLi in a search box.
        # UNION-based payloads let an attacker dump arbitrary columns/tables,
        # including usernames and password hashes from the users table.
        # ---------------------------------------------------------------
        query = (
            "SELECT counterparty, amount, note FROM transactions "
            "WHERE user_id = " + str(user["uid"]) +
            " AND note LIKE '%" + q + "%'"
        )
        try:
            rows = db.execute(query).fetchall()
            for r in rows:
                results_html += f"<tr><td>{r[0]}</td><td>{r[1]}</td><td>{r[2]}</td></tr>"
        except Exception as e:
            results_html = f"<tr><td colspan=3><pre>{e}</pre></td></tr>"
    # VULN (A03): q is reflected into the page unescaped -> reflected XSS.
    body = f"""<div class="card"><h2>Search your transactions</h2>
      <form method="get"><input name="q" value="{q}" placeholder="search notes...">
      <button>Search</button></form>
      <p class="muted">Showing results for: {q}</p>
      <table><tr><th>Counterparty</th><th>Amount</th><th>Note</th></tr>{results_html}</table>
    </div>"""
    return page("Search", body, user)


@app.route("/support", methods=["GET", "POST"])
def support():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    db = get_db()
    if request.method == "POST":
        db.execute(
            "INSERT INTO support_messages (user_id,username,subject,body,created_at) "
            "VALUES (?,?,?,?,?)",
            (user["uid"], user["username"], request.form.get("subject", ""),
             request.form.get("body", ""), time.strftime("%Y-%m-%d %H:%M")),
        )
        db.commit()
        return page("Support", "<div class='card'>Thanks, an agent will review your "
                    "message shortly.</div>", user)
    body = """<div class="card"><h2>Contact support</h2>
      <form method="post">
        <label>Subject</label><input name="subject">
        <label>Message</label><textarea name="body" rows="4"></textarea>
        <button>Send to support</button>
      </form>
      <p class="muted">A support agent (admin) will read this in the back office.</p>
    </div>"""
    return page("Support", body, user)


# ===========================================================================
# Profile + avatar (SSRF)
# ===========================================================================
@app.route("/profile", methods=["GET"])
def profile():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    fetched = request.args.get("_fetched", "")
    body = f"""<div class="card"><h2>Profile</h2>
      <p>Import a profile picture from a URL and we'll fetch it for you.</p>
      <form method="post" action="/profile/avatar">
        <label>Image URL</label><input name="url" value="http://127.0.0.1:5000/static/logo.png">
        <button>Import avatar</button>
      </form>
      <pre class="muted">{fetched}</pre>
    </div>"""
    return page("Profile", body, user)


@app.route("/profile/avatar", methods=["POST"])
def avatar():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    url = request.form.get("url", "")
    # -------------------------------------------------------------------
    # VULN (A10): the server fetches any URL the user supplies, with no
    # allow-list, no scheme restriction and no block on internal ranges.
    # An attacker can reach internal services, cloud metadata (169.254.169.254),
    # or localhost-only endpoints and read the response.
    # -------------------------------------------------------------------
    try:
        r = requests.get(url, timeout=4)
        preview = r.text[:2000]
        fetched = f"Fetched {len(r.content)} bytes from {url} (HTTP {r.status_code})\n\n{preview}"
    except Exception as e:
        fetched = f"Error fetching {url}: {e}"
    resp = make_response(redirect(url_for("profile", _fetched=fetched)))
    return resp


@app.route("/internal/secret")
def internal_secret():
    # "Internal-only" endpoint: it trusts that only the server itself (localhost)
    # can reach it. SSRF via /profile/avatar makes the server reach it for us.
    if request.remote_addr not in ("127.0.0.1", "::1"):
        return "forbidden", 403
    return "INTERNAL-API-KEY=fw_live_8f3b1c9d4e5a  (dump of secrets service)"


# ===========================================================================
# IDOR APIs
# ===========================================================================
@app.route("/api/account/<int:account_id>")
def api_account(account_id):
    user = current_user()
    if not user:
        return {"error": "unauthenticated"}, 401
    # VULN (A01): having ANY valid session is treated as authorisation to read
    # ANY account. There is no check that account_id belongs to the caller.
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE id = ?", (account_id,)).fetchone()
    if not row:
        return {"error": "not found"}, 404
    return {
        "id": row["id"], "username": row["username"], "full_name": row["full_name"],
        "email": row["email"], "ssn": row["ssn"], "balance": row["balance"],
        "role": row["role"],
    }


@app.route("/api/user/<int:user_id>")
def api_user(user_id):
    user = current_user()
    if not user:
        return {"error": "unauthenticated"}, 401
    # VULN (A01): same IDOR pattern, exposing PII of arbitrary users.
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        return {"error": "not found"}, 404
    return {"id": row["id"], "username": row["username"],
            "full_name": row["full_name"], "email": row["email"], "ssn": row["ssn"]}


# ===========================================================================
# Admin
# ===========================================================================
@app.route("/admin")
def admin():
    user = current_user()
    # VULN (A01 / A07): authorisation relies solely on the 'role' claim inside the
    # JWT. Because the JWT verifier accepts alg:none (and the secret is weak), the
    # attacker can mint a token with role=admin and walk straight in.
    if not user or user.get("role") != "admin":
        return page("Forbidden", "<div class='card'>403 - admins only.</div>"), 403
    db = get_db()
    users = db.execute("SELECT id,username,full_name,email,ssn,balance,role "
                       "FROM users").fetchall()
    rows = ""
    for u in users:
        rows += (f"<tr><td>{u['id']}</td><td>{u['username']}</td><td>{u['full_name']}</td>"
                 f"<td>{u['email']}</td><td>{u['ssn']}</td><td>${u['balance']:,}</td>"
                 f"<td>{u['role']}</td></tr>")
    body = f"""<div class="card"><h2>Admin · all customers</h2>
      <table><tr><th>ID</th><th>User</th><th>Name</th><th>Email</th><th>SSN</th>
      <th>Balance</th><th>Role</th></tr>{rows}</table>
      <p><a href="/admin/support">Support inbox</a></p></div>"""
    return page("Admin", body, user)


@app.route("/admin/support")
def admin_support():
    user = current_user()
    if not user or user.get("role") != "admin":
        return page("Forbidden", "<div class='card'>403 - admins only.</div>"), 403
    db = get_db()
    msgs = db.execute("SELECT * FROM support_messages ORDER BY id DESC").fetchall()
    items = ""
    for m in msgs:
        # VULN (A03): support body rendered unescaped in the ADMIN's browser.
        # A stored-XSS payload submitted by any user runs with the admin's session
        # -> session theft -> account takeover (the headline exploit chain).
        items += (f"<div class='card'><b>{m['subject']}</b> "
                  f"<span class='muted'>from {m['username']}</span><br>{m['body']}</div>")
    body = f"<h2>Support inbox</h2>{items or '<div class=card>No messages.</div>'}"
    return page("Support inbox", body, user)


if __name__ == "__main__":
    init_db()
    # VULN (A05): debug=True exposes the interactive Werkzeug debugger and full
    # stack traces to anyone who can reach the app. The debugger allows arbitrary
    # Python execution (RCE) if the PIN is bypassed or disabled.
    app.run(host="127.0.0.1", port=5000, debug=True)
