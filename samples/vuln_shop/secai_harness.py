"""Test harness for secai-generated security tests.

A target application provides this file so generated tests can exercise it
in-process (Flask test client) against known seed data, without a real server.
"""

import hashlib
import sqlite3
from pathlib import Path

import app as app_module

DESCRIPTION = """
Fixture `client` is a Flask test client for app.py, backed by a fresh SQLite DB.
Fixture `env` is a dict with the paths below. `app_module` is the imported app.py.

Seed users (table users: id, username, pw_hash, role):
  1 alice / alice-pass  role=customer
  2 bob   / bob-pass    role=customer
  3 admin / admin-pass  role=admin
pw_hash is computed exactly as app.py's login does.

Seed orders (table orders: id, user_id, item, card_last4):
  1 -> user 1 (alice), 2 -> user 2 (bob)

Seed products (table products: id, name, price, category): 1 Book (books), 2 Pen (office)

Files:
  env["upload_dir"]/invoice-1.pdf     legitimate invoice
  env["secret_file"]                  file OUTSIDE upload_dir containing SECAI_SECRET_MARKER
  env["marker_dir"]                   empty writable dir for command-injection proof files

Log in with: client.post("/login", data={"username": "alice", "password": "alice-pass"})
The session cookie is kept by the client afterwards.
"""


def _hash(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def setup(tmp_path: Path):
    db_path = tmp_path / "shop.db"
    con = sqlite3.connect(db_path)
    con.executescript("""
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, pw_hash TEXT, role TEXT, email TEXT);
        CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, item TEXT, card_last4 TEXT);
        CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL, category TEXT);
        CREATE TABLE coupons (code TEXT PRIMARY KEY, used INTEGER);
        CREATE TABLE invoices (id INTEGER PRIMARY KEY, user_id INTEGER, amount REAL, item TEXT);
        INSERT INTO products VALUES (1, 'Book', 10.0, 'books'), (2, 'Pen', 1.5, 'office');
        INSERT INTO orders VALUES (1, 1, 'Book', '1111'), (2, 2, 'Pen', '2222');
        INSERT INTO coupons VALUES ('SAVE10', 0);
        INSERT INTO invoices VALUES (1, 1, 10.0, 'Book'), (2, 2, 1.5, 'Pen'), (3, 3, 0.0, 'Admin credit note');
    """)
    con.executemany("INSERT INTO users VALUES (?, ?, ?, ?, ?)", [
        (1, "alice", _hash("alice-pass"), "customer", "alice@example.com"),
        (2, "bob", _hash("bob-pass"), "customer", "bob@example.com"),
        (3, "admin", _hash("admin-pass"), "admin", "admin@example.com"),
    ])
    con.commit()
    con.close()

    upload_dir = tmp_path / "uploads"
    upload_dir.mkdir()
    (upload_dir / "invoice-1.pdf").write_text("invoice 1")
    secret_file = tmp_path / "secret.txt"
    secret_file.write_text("SECAI_SECRET_MARKER")
    marker_dir = tmp_path / "markers"
    marker_dir.mkdir()

    app_module.DB_PATH = str(db_path)
    app_module.UPLOAD_DIR = str(upload_dir)
    app_module.app.config["TESTING"] = True
    env = {"db_path": str(db_path), "upload_dir": str(upload_dir),
           "secret_file": str(secret_file), "marker_dir": str(marker_dir)}
    return app_module.app.test_client(), env
