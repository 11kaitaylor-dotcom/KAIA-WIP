"""
KAIA Tool Audit Manager

Records tool execution attempts and outcomes.
"""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path


class ToolAuditManager:
    """Stores and retrieves tool execution history."""

    def __init__(self, db_path=None):

        if db_path is None:
            db_path = Path(__file__).with_name(
                "kaia_tool_audit.db"
            )

        self.connection = sqlite3.connect(str(db_path))
        self.connection.row_factory = sqlite3.Row

        self._initialise()

    def _initialise(self):
        """Create the audit table."""

        self.connection.execute("""
            CREATE TABLE IF NOT EXISTS tool_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_id INTEGER,
                tool_name TEXT NOT NULL,
                outcome TEXT NOT NULL,
                details TEXT,
                created_at TEXT NOT NULL
            )
        """)

        self.connection.commit()

    def record(
        self,
        agent_id,
        tool_name,
        outcome,
        details=""
    ):
        """Record a tool execution attempt."""

        created_at = datetime.now(
            timezone.utc
        ).isoformat(timespec="seconds")

        with self.connection:
            cursor = self.connection.execute(
                """
                INSERT INTO tool_audit (
                    agent_id,
                    tool_name,
                    outcome,
                    details,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    agent_id,
                    tool_name,
                    outcome,
                    details,
                    created_at
                )
            )

        return cursor.lastrowid

    def list_entries(self, agent_id=None, limit=100):
        """Retrieve recent audit entries."""

        query = "SELECT * FROM tool_audit"
        parameters = []

        if agent_id is not None:
            query += " WHERE agent_id = ?"
            parameters.append(agent_id)

        query += " ORDER BY id DESC LIMIT ?"
        parameters.append(limit)

        rows = self.connection.execute(
            query,
            parameters
        ).fetchall()

        return [dict(row) for row in rows]

    def close(self):
        """Close the database connection."""

        self.connection.close()
