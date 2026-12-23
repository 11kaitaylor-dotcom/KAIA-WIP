
"""
KAIA Core - Agent Work Reporting

Stores and retrieves reports submitted by specialist agents.
"""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path


class ReportManager:
    """Persistent reporting system for KAIA agents."""

    def __init__(self, db_path=None):

        if db_path is None:
            db_path = Path(__file__).with_name("kaia_reports.db")

        self.connection = sqlite3.connect(str(db_path))
        self.connection.row_factory = sqlite3.Row

        self._initialise()

    def _initialise(self):
        """Create the reports database."""

        self.connection.execute("""
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id INTEGER NOT NULL,
                agent_id INTEGER NOT NULL,
                agent_name TEXT NOT NULL,
                outcome TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        self.connection.commit()

    def submit_report(
        self,
        task_id,
        agent_id,
        agent_name,
        outcome,
        content
    ):
        """Submit a report for an assigned task."""

        for label, value in (
            ("Agent name", agent_name),
            ("Report outcome", outcome),
            ("Report content", content),
        ):
            if not isinstance(value, str):
                raise ValueError(f"{label} must be text.")

        agent_name = agent_name.strip()
        outcome = outcome.lower().strip()
        content = content.strip()

        valid_outcomes = [
            "progress",
            "completed",
            "blocked",
            "failed"
        ]

        if not agent_name:
            raise ValueError("Agent name cannot be empty.")

        if outcome not in valid_outcomes:
            raise ValueError("Invalid report outcome.")

        if not content:
            raise ValueError("Report content cannot be empty.")

        created_at = datetime.now(
            timezone.utc
        ).isoformat(timespec="seconds")

        cursor = self.connection.execute(
            """
            INSERT INTO reports (
                task_id,
                agent_id,
                agent_name,
                outcome,
                content,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                task_id,
                agent_id,
                agent_name,
                outcome,
                content,
                created_at
            )
        )

        self.connection.commit()

        return cursor.lastrowid

    def get_report(self, report_id):
        """Retrieve a report by ID."""

        row = self.connection.execute(
            "SELECT * FROM reports WHERE id = ?",
            (report_id,)
        ).fetchone()

        return dict(row) if row else None

    def list_reports(self, task_id=None, agent_id=None):
        """Retrieve reports with optional filters."""

        query = "SELECT * FROM reports WHERE 1=1"
        parameters = []

        if task_id is not None:
            query += " AND task_id = ?"
            parameters.append(task_id)

        if agent_id is not None:
            query += " AND agent_id = ?"
            parameters.append(agent_id)

        query += " ORDER BY id DESC"

        rows = self.connection.execute(
            query, parameters
        ).fetchall()

        return [dict(row) for row in rows]

    def close(self):
        """Close the database connection."""

        self.connection.close()

