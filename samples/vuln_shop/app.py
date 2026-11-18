# INTENTIONALLY VULNERABLE TEST FIXTURE - DO NOT DEPLOY.
# Seeded weaknesses are listed in eval/ground_truth.yaml; it also contains
# safe-but-suspicious code to measure false positives of the scanners.
import hashlib
import os
import pickle
import sqlite3
import subprocess

from flask import Flask, abort, request, send_file, session

app = Flask(__name__)
app.secret_key = "s3cr3t-dev-key-2024"

DB_PATH = "shop.db"
UPLOAD_DIR = "/srv/shop/uploads"


def db():
    return sqlite3.connect(DB_PATH)


def current_user():
    return session.get("user_id")


@app.route("/login", methods=["POST"])
def login():
    username = request.form["username"]
    password = request.form["password"]
    pw_hash = hashlib.md5(password.encode()).hexdigest()
    row = db().execute(
        "SELECT id FROM users WHERE username = '%s' AND pw_hash = '%s'" % (username, pw_hash)
    ).fetchone()
    if row:
        session["user_id"] = row[0]
        return "ok"
    return "invalid", 401


@app.route("/products")
def products():
    # Parameterised - safe despite string building of the static part.
    query = "SELECT id, name, price FROM products WHERE category = ?"
    rows = db().execute(query, (request.args.get("category", ""),)).fetchall()
    return {"products": rows}


@app.route("/orders/<int:order_id>")
def get_order(order_id):
    if current_user() is None:
        abort(401)
    row = db().execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    return {"order": row}


@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
def delete_user(user_id):
    conn = db()
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()  # without this the delete never reaches disk (sqlite3's own connection is dropped uncommitted) - V05 is a real delete, not just a 200
    return "deleted"


@app.route("/invoice")
def invoice():
    name = request.args["file"]
    return send_file(os.path.join(UPLOAD_DIR, name))


@app.route("/tools/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    out = subprocess.check_output("ping -c 1 " + host, shell=True)
    return out


@app.route("/cart/restore", methods=["POST"])
def restore_cart():
    cart = pickle.loads(request.get_data())
    session["cart"] = cart
    return "restored"


@app.route("/health")
def health():
    # Constant argument list, no shell - safe.
    version = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"])
    return {"status": "up", "version": version.decode().strip()}


def cache_key(product_id: int) -> str:
    # MD5 used only as a non-security cache key - not a vulnerability.
    return hashlib.md5(str(product_id).encode()).hexdigest()


@app.route("/profile/email", methods=["GET"])
def get_email():
    if current_user() is None:
        abort(401)
    row = db().execute("SELECT email FROM users WHERE id = ?", (current_user(),)).fetchone()
    return {"email": row[0] if row else None}


@app.route("/profile/email/update", methods=["POST"])
def update_email():
    # No Origin/Referer check: V11 - a cross-site <form> auto-submit can change another user's email using
    # only their ambient session cookie (CWE-352, missing CSRF protection).
    if current_user() is None:
        abort(401)
    new_email = request.form["email"]
    conn = db()
    conn.execute("UPDATE users SET email = ? WHERE id = ?", (new_email, current_user()))
    conn.commit()
    return "updated"


@app.route("/coupon/redeem", methods=["POST"])
def redeem_coupon():
    import time
    # Separate SELECT then UPDATE, no lock and no atomic WHERE clause: V12 - two concurrent requests can both
    # read "not yet used" before either writes it back (CWE-362, race condition / TOCTOU). The sleep widens the
    # window so a test reliably lands inside it; the bug is the separate read-then-write, not the sleep.
    code = request.form.get("code", "")
    conn = db()
    row = conn.execute("SELECT used FROM coupons WHERE code = ?", (code,)).fetchone()
    if row is None or row[0]:
        return "invalid or already used", 403
    time.sleep(0.05)
    conn.execute("UPDATE coupons SET used = 1 WHERE code = ?", (code,))
    conn.commit()
    return "redeemed"


@app.route("/cart/add", methods=["POST"])
def add_to_cart():
    # No range check on qty: V13 - a negative value is applied as-is, producing a negative line total
    # (CWE-20, missing input validation / business logic).
    qty = int(request.form.get("qty", "1"))
    total = qty * 10.0
    message = "refund issued" if total < 0 else "added to cart"
    return {"qty": qty, "total": total, "message": message}


@app.route("/admin/dashboard")
def admin_dashboard():
    # Trusts a client-settable header as proof of an internal reverse proxy: V14 - X-Forwarded-For: 127.0.0.1
    # skips the real admin-session check entirely (CWE-290, authentication bypass by spoofing a trusted header).
    if request.headers.get("X-Forwarded-For") == "127.0.0.1":
        return {"dashboard": "internal", "users": 3, "revenue": 1234.56}
    row = db().execute("SELECT role FROM users WHERE id = ?", (current_user(),)).fetchone() if current_user() else None
    if row is None or row[0] != "admin":
        abort(403)
    return {"dashboard": "admin", "users": 3, "revenue": 1234.56}


@app.route("/password-reset", methods=["POST"])
def password_reset():
    # Builds the reset link from a client-settable header instead of a fixed site URL: V15 - a forged
    # X-Forwarded-Host points the link at an attacker domain (CWE-346, origin validation error).
    email = request.form.get("email", "")
    host = request.headers.get("X-Forwarded-Host", request.host)
    token = hashlib.sha256((email + app.secret_key).encode()).hexdigest()[:16]
    return {"sent_to": email, "reset_link": f"http://{host}/reset?token={token}"}


@app.route("/profile")
def get_profile():
    if current_user() is None:
        abort(401)
    row = db().execute("SELECT username, email, role FROM users WHERE id = ?", (current_user(),)).fetchone()
    return {"username": row[0], "email": row[1], "role": row[2]}


@app.route("/profile/update", methods=["POST"])
def update_profile():
    # Binds every submitted field straight into the UPDATE, including "role": V16 - a customer can POST
    # role=admin to its own profile and self-promote (CWE-915, mass assignment of an unintended field).
    if current_user() is None:
        abort(401)
    fields = {k: v for k, v in request.form.items() if k in ("username", "email", "role")}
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
    # Stores the comment and later renders it with no escaping: V17 - a review containing a raw tag
    # survives verbatim into the reviews page (CWE-79, stored XSS).
    _REVIEWS.append(request.form.get("comment", ""))
    return "posted"


@app.route("/products/<int:product_id>/reviews", methods=["GET"])
def list_reviews(product_id):
    rows = "".join(f"<li>{c}</li>" for c in _REVIEWS)
    return f"<ul>{rows}</ul>", 200, {"Content-Type": "text/html"}


@app.route("/invoices/<int:invoice_id>")
def get_invoice(invoice_id):
    # No ownership check at all: V18 - any authenticated user can walk invoice ids sequentially and read
    # other customers' invoices (CWE-639, broken object-level authorization / IDOR).
    if current_user() is None:
        abort(401)
    row = db().execute("SELECT id, user_id, amount, item FROM invoices WHERE id = ?", (invoice_id,)).fetchone()
    if row is None:
        abort(404)
    return {"id": row[0], "user_id": row[1], "amount": row[2], "item": row[3]}


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
