"""Seeds the SQLite DB, then starts the Flask app for HTTP-mode security tests (see secai_target.yaml)."""
import hashlib
import os
import sqlite3

import app as app_module

app_module.DB_PATH = os.environ.get("SECAI_DB_PATH", app_module.DB_PATH)


def _hash(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def seed() -> None:
    con = sqlite3.connect(app_module.DB_PATH)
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


if __name__ == "__main__":
    seed()
    app_module.app.run(host="0.0.0.0", port=5000, threaded=True)  # most real deployments handle requests concurrently; a race-condition bug needs this to be observable at all
