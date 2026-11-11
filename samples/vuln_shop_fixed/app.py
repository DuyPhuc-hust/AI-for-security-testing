# Fixed version of samples/vuln_shop/app.py. Every seeded weakness is remediated,
# so a valid security test FAILS on vuln_shop and PASSES here.
import hashlib
import hmac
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


if __name__ == "__main__":
    app.run(host="127.0.0.1", debug=os.environ.get("FLASK_DEBUG") == "1")
