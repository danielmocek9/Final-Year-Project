"""Database operations and schema."""
import sqlite3
import time
from config import DB_PATH


def _init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS tasks (
            task_id INTEGER PRIMARY KEY,
            filename TEXT,
            malware_name TEXT,
            status TEXT,
            submitted_at REAL,
            completed_at REAL
        )
    """)
    conn.commit()
    conn.close()


def _add_task_to_db(task_id, filename, malware_name="—", status="pending"):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("SELECT task_id FROM tasks WHERE task_id = ?", (task_id,))
    exists = cursor.fetchone()

    now = time.time()
    if exists:

        cursor.execute("""
            UPDATE tasks
            SET malware_name = ?, status = ?, completed_at = ?
            WHERE task_id = ?
        """, (malware_name, status, now if status in ["completed", "reported", "failed"] else None, task_id))
    else:

        cursor.execute("""
            INSERT INTO tasks (task_id, filename, malware_name, status, submitted_at, completed_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (task_id, filename, malware_name, status, now, None))

    conn.commit()
    conn.close()


def _get_all_tasks():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM tasks ORDER BY submitted_at DESC")
    tasks = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return tasks


_init_db()
