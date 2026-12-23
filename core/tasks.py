
"""
KAIA Core - Task Management

Creates, retrieves, updates and completes tasks.
"""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path


class TaskManager:
    """Persistent task management for KAIA."""

    def __init__(self, db_path=None):

        if db_path is None:
            db_path = Path(__file__).with_name("kaia_tasks.db")

        self.connection = sqlite3.connect(str(db_path))
        self.connection.row_factory = sqlite3.Row

        self._initialise()

    def _initialise(self):
        """Create the task database."""

        self.connection.execute("""
            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT DEFAULT '',
                status TEXT NOT NULL DEFAULT 'pending',
                priority TEXT NOT NULL DEFAULT 'normal',
                assigned_to TEXT NOT NULL DEFAULT 'KAIA',
                created_at TEXT NOT NULL,
                deadline TEXT,
                completed_at TEXT
            )
        """)

        self.connection.commit()

    def create_task(
        self,
        title,
        description="",
        priority="normal",
        assigned_to="KAIA",
        deadline=None
    ):
        """Create a new task."""

        for label, value in (
            ("Task title", title),
            ("Task description", description),
            ("Task priority", priority),
            ("Assignee", assigned_to),
        ):
            if not isinstance(value, str):
                raise ValueError(f"{label} must be text.")

        title = title.strip()
        priority = priority.lower().strip()
        assigned_to = assigned_to.strip()

        valid_priorities = [
            "low", "normal", "high", "critical"
        ]

        if not title:
            raise ValueError("Task title cannot be empty.")

        if priority not in valid_priorities:
            raise ValueError("Invalid task priority.")

        if not assigned_to:
            raise ValueError("Assignee cannot be empty.")

        created_at = datetime.now(
            timezone.utc
        ).isoformat(timespec="seconds")

        cursor = self.connection.execute(
            """
            INSERT INTO tasks (
                title,
                description,
                priority,
                assigned_to,
                created_at,
                deadline
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                title,
                description.strip(),
                priority,
                assigned_to,
                created_at,
                deadline
            )
        )

        self.connection.commit()

        return cursor.lastrowid

    def get_task(self, task_id):
        """Retrieve a task by ID."""

        row = self.connection.execute(
            "SELECT * FROM tasks WHERE id = ?",
            (task_id,)
        ).fetchone()

        return dict(row) if row else None

    def list_tasks(self, status=None):
        """Retrieve tasks, optionally filtered by status."""

        query = "SELECT * FROM tasks"
        parameters = []

        if status:
            query += " WHERE status = ?"
            parameters.append(status)

        query += " ORDER BY id DESC"

        rows = self.connection.execute(
            query, parameters
        ).fetchall()

        return [dict(row) for row in rows]

    def assign_task(self, task_id, assigned_to):
        """Assign a task to a person or agent."""

        if not isinstance(assigned_to, str):
            raise ValueError("Assignee must be text.")

        assigned_to = assigned_to.strip()

        if not assigned_to:
            raise ValueError("Assignee cannot be empty.")

        cursor = self.connection.execute(
            """
            UPDATE tasks
            SET assigned_to = ?
            WHERE id = ?
            """,
            (assigned_to, task_id)
        )

        self.connection.commit()

        return cursor.rowcount > 0

    def update_status(self, task_id, status):
        """Change a task's status."""

        valid_statuses = [
            "pending",
            "in_progress",
            "completed",
            "cancelled",
            "blocked",
            "failed"
        ]

        if status not in valid_statuses:
            raise ValueError("Invalid task status.")

        completed_at = None

        if status == "completed":
            completed_at = datetime.now(
                timezone.utc
            ).isoformat(timespec="seconds")

        cursor = self.connection.execute(
            """
            UPDATE tasks
            SET status = ?, completed_at = ?
            WHERE id = ?
            """,
            (status, completed_at, task_id)
        )

        self.connection.commit()

        return cursor.rowcount > 0

    def delete_task(self, task_id):
        """Delete a task by ID."""

        cursor = self.connection.execute(
            "DELETE FROM tasks WHERE id = ?",
            (task_id,)
        )

        self.connection.commit()

        return cursor.rowcount > 0

    def close(self):
        """Close the database connection."""

        self.connection.close()

