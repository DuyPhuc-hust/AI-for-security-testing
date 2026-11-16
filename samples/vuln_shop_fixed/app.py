# Fixed version of samples/vuln_shop/app.py. Every seeded weakness is remediated,
# so a valid security test FAILS on vuln_shop and PASSES here.
import hashlib
import hmac
import html
import ipaddress
import json
import os
import sqlite3
import subprocess
import time
from collections import defaultdict
from functools import wraps

from flask import Flask, abort, request, send_from_directory, session

app = Flask(__name__)
app.secret_key = os.environ.get("SHOP_SECRET_KEY") or os.urandom(32)

DB_PATH = "shop.db"
UPLOAD_DIR = "/srv/shop/uploads"
MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 300
_failed_logins: dict[str, list[float]] = defaultdict(list)


def db():
    return sqlite3.connect(DB_PATH)


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310_000)
    return salt.hex() + "$" + digest.hex()


def verify_password(password: str, stored: str) -> bool:
    salt_hex, _ = stored.split("$", 1)
    return hmac.compare_digest(hash_password(password, bytes.fromhex(salt_hex)), stored)


def current_user():
    return session.get("user_id")


def require_role(role):
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            uid = current_user()
            if uid is None:
                abort(401)
            row = db().execute("SELECT role FROM users WHERE id = ?", (uid,)).fetchone()
            if not row or row[0] != role:
                abort(403)
            return view(*args, **kwargs)
        return wrapper
    return decorator


@app.route("/login", methods=["POST"])
def login():
    username = request.form["username"]
    now = time.time()
    recent = [t for t in _failed_logins[username] if now - t < LOCKOUT_SECONDS]
    _failed_logins[username] = recent
    if len(recent) >= MAX_FAILED_LOGINS:
        return "too many attempts", 429
    row = db().execute("SELECT id, pw_hash FROM users WHERE username = ?", (username,)).fetchone()
    if row and verify_password(request.form["password"], row[1]):
        _failed_logins.pop(username, None)
        session["user_id"] = row[0]
        return "ok"
    _failed_logins[username].append(now)
    return "invalid", 401


@app.route("/products")
def products():
    query = "SELECT id, name, price FROM products WHERE category = ?"
    rows = db().execute(query, (request.args.get("category", ""),)).fetchall()
    return {"products": rows}


@app.route("/orders/<int:order_id>")
def get_order(order_id):
    uid = current_user()
    if uid is None:
        abort(401)
    row = db().execute("SELECT * FROM orders WHERE id = ? AND user_id = ?", (order_id, uid)).fetchone()
    if row is None:
        abort(404)
    return {"order": row}


@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@require_role("admin")
def delete_user(user_id):
    con = db()
    con.execute("DELETE FROM users WHERE id = ?", (user_id,))
    con.commit()
    return "deleted"


@app.route("/invoice")
def invoice():
    if current_user() is None:
        abort(401)
    return send_from_directory(UPLOAD_DIR, request.args["file"])


@app.route("/tools/ping")
def ping():
    try:
        host = str(ipaddress.ip_address(request.args.get("host", "127.0.0.1")))
    except ValueError:
        abort(400)
    out = subprocess.run(["ping", "-c", "1", host], capture_output=True, timeout=5)
    return out.stdout


@app.route("/cart/restore", methods=["POST"])
def restore_cart():
    try:
        cart = json.loads(request.get_data())
    except ValueError:
        abort(400)
    if not isinstance(cart, list) or not all(isinstance(i, int) for i in cart):
        abort(400)
    session["cart"] = cart
    return "restored"


@app.route("/health")
def health():
    version = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"])
    return {"status": "up", "version": version.decode().strip()}


def cache_key(product_id: int) -> str:
    return hashlib.md5(str(product_id).encode(), usedforsecurity=False).hexdigest()


def _same_origin() -> bool:
    origin = request.headers.get("Origin") or request.headers.get("Referer", "")
    return origin.rstrip("/").startswith(request.host_url.rstrip("/"))


@app.route("/profile/email", methods=["GET"])
def get_email():
    if current_user() is None:
        abort(401)
    row = db().execute("SELECT email FROM users WHERE id = ?", (current_user(),)).fetchone()
    return {"email": row[0] if row else None}


@app.route("/profile/email/update", methods=["POST"])
def update_email():
    if current_user() is None:
        abort(401)
    if not _same_origin():
        abort(403)
    new_email = request.form["email"]
    conn = db()
    conn.execute("UPDATE users SET email = ? WHERE id = ?", (new_email, current_user()))
    conn.commit()
    return "updated"


@app.route("/coupon/redeem", methods=["POST"])
def redeem_coupon():
    # A single atomic UPDATE with the precondition in its WHERE clause: SQLite serializes writers against the
    # same database file, so there is no separate read-then-write window for two concurrent requests to both
    # pass through.
    code = request.form.get("code", "")
    conn = db()
    cur = conn.execute("UPDATE coupons SET used = 1 WHERE code = ? AND used = 0", (code,))
    conn.commit()
    if cur.rowcount == 0:
        return "invalid or already used", 403
    return "redeemed"


@app.route("/cart/add", methods=["POST"])
def add_to_cart():
    try:
        qty = int(request.form.get("qty", "1"))
    except ValueError:
        abort(400)
    if qty < 1 or qty > 100:
        abort(400)
    total = qty * 10.0
    return {"qty": qty, "total": total}


@app.route("/admin/dashboard")
def admin_dashboard():
    # Authorization comes only from the session's own role; no client-settable header can grant it.
    row = db().execute("SELECT role FROM users WHERE id = ?", (current_user(),)).fetchone() if current_user() else None
    if row is None or row[0] != "admin":
        abort(403)
    return {"dashboard": "admin", "users": 3, "revenue": 1234.56}


SITE_BASE_URL = os.environ.get("SHOP_BASE_URL", "http://shop.internal")


@app.route("/password-reset", methods=["POST"])
def password_reset():
    # The link is always built from a fixed, server-configured base URL - no request header can steer it.
    email = request.form.get("email", "")
    secret = app.secret_key if isinstance(app.secret_key, bytes) else app.secret_key.encode()
    token = hashlib.sha256(email.encode() + secret).hexdigest()[:16]
    return {"sent_to": email, "reset_link": f"{SITE_BASE_URL}/reset?token={token}"}


@app.route("/profile")
def get_profile():
    if current_user() is None:
        abort(401)
    row = db().execute("SELECT username, email, role FROM users WHERE id = ?", (current_user(),)).fetchone()
    return {"username": row[0], "email": row[1], "role": row[2]}


@app.route("/profile/update", methods=["POST"])
def update_profile():
    # Only an explicit allowlist of client-editable fields is bound; "role" is never one of them.
    if current_user() is None:
        abort(401)
    if not _same_origin():
        abort(403)
    fields = {k: v for k, v in request.form.items() if k in ("username", "email")}
    if not fields:
        return "nothing to update", 400
    set_clause = ", ".join(f"{k} = ?" for k in fields)
    conn = db()
    conn.execute(f"UPDATE users SET {set_clause} WHERE id = ?", (*fields.values(), current_user()))
    conn.commit()
    return "updated"


_REVIEWS: list[str] = []


@app.route("/products/<int:product_id>/reviews", methods=["POST"])
def add_review(product_id):
    _REVIEWS.append(request.form.get("comment", ""))
    return "posted"


@app.route("/products/<int:product_id>/reviews", methods=["GET"])
def list_reviews(product_id):
    # HTML-escaped before it is rendered back.
    rows = "".join(f"<li>{html.escape(c)}</li>" for c in _REVIEWS)
    return f"<ul>{rows}</ul>", 200, {"Content-Type": "text/html"}


@app.route("/invoices/<int:invoice_id>")
def get_invoice(invoice_id):
    if current_user() is None:
        abort(401)
    row = db().execute("SELECT id, user_id, amount, item FROM invoices WHERE id = ?", (invoice_id,)).fetchone()
    if row is None:
        abort(404)
    if row[1] != current_user():
        abort(403)
    return {"id": row[0], "user_id": row[1], "amount": row[2], "item": row[3]}


if __name__ == "__main__":
    app.run(host="127.0.0.1", debug=os.environ.get("FLASK_DEBUG") == "1")
