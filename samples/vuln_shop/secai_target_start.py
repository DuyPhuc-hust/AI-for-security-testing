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
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, pw_hash TEXT, role TEXT);
        CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, item TEXT, card_last4 TEXT);
        CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL, category TEXT);
        INSERT INTO products VALUES (1, 'Book', 10.0, 'books'), (2, 'Pen', 1.5, 'office');
        INSERT INTO orders VALUES (1, 1, 'Book', '1111'), (2, 2, 'Pen', '2222');
    """)
    con.executemany("INSERT INTO users VALUES (?, ?, ?, ?)", [
        (1, "alice", _hash("alice-pass"), "customer"),
        (2, "bob", _hash("bob-pass"), "customer"),
        (3, "admin", _hash("admin-pass"), "admin"),
    ])
    con.commit()
    con.close()


if __name__ == "__main__":
    seed()
    app_module.app.run(host="0.0.0.0", port=5000)
