import sqlite3
from werkzeug.security import generate_password_hash

DB_PATH = "securetask.db"

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn

def init_db():
    conn = get_db()
    cur = conn.cursor()

    cur.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('user', 'admin'))
        );

        CREATE TABLE IF NOT EXISTS sessions (
            session_id TEXT PRIMARY KEY,
            user_id INTEGER,
            role TEXT NOT NULL DEFAULT 'anonymous',
            theme TEXT NOT NULL DEFAULT 'light',
            created_at REAL NOT NULL,
            last_active REAL NOT NULL,
            expires_at REAL NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
        );
    """)

    # Seed default accounts if empty
    cur.execute("SELECT COUNT(*) FROM users")
    if cur.fetchone()[0] == 0:
        seed_users = [
            ("user1", generate_password_hash("user1pass"), "user"),
            ("user2", generate_password_hash("user2pass"), "user"),
            ("admin", generate_password_hash("adminpass"), "admin"),
        ]
        cur.executemany(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            seed_users,
        )

        # Fetch IDs for seeding private tasks
        u1 = cur.execute("SELECT id FROM users WHERE username = 'user1'").fetchone()["id"]
        u2 = cur.execute("SELECT id FROM users WHERE username = 'user2'").fetchone()["id"]

        seed_tasks = [
            (u1, "User1 Private Task", "Confidential notes belonging only to user1."),
            (u1, "Finish CS 456 Lab", "Verify session rotation and logout invalidation."),
            (u2, "User2 Private Task", "Secret project plan belonging only to user2."),
        ]
        cur.executemany(
            "INSERT INTO tasks (owner_id, title, description) VALUES (?, ?, ?)",
            seed_tasks,
        )

    conn.commit()
    conn.close()