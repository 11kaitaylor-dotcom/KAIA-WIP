
"""
KAIA Agent Management

Registers, retrieves and manages specialist agents.
"""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
import json


class AgentManager:
    """Persistent registry for KAIA's specialist agents."""

    def __init__(self, db_path=None):

        if db_path is None:
            db_path = Path(__file__).with_name("kaia_agents.db")

        self.connection = sqlite3.connect(str(db_path))
        self.connection.row_factory = sqlite3.Row

        self._initialise()

    def _initialise(self):
        """Create the agent database."""

        self.connection.execute("""
            CREATE TABLE IF NOT EXISTS agents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                department TEXT NOT NULL,
                role TEXT NOT NULL,
                description TEXT DEFAULT '',
                capabilities TEXT DEFAULT '[]',
                status TEXT NOT NULL DEFAULT 'active',
                created_at TEXT NOT NULL
            )
        """)

        self.connection.commit()

    def register_agent(
        self,
        name,
        department,
        role,
        description="",
        capabilities=None
    ):
        """Register a new specialist agent."""

        for label, value in (
            ("Name", name),
            ("Department", department),
            ("Role", role),
            ("Description", description),
        ):
            if not isinstance(value, str):
                raise ValueError(f"{label} must be text.")

        name = name.strip()
        department = department.strip()
        role = role.strip()

        if not name or not department or not role:
            raise ValueError(
                "Name, department and role are required."
            )

        if capabilities is None:
            capabilities = []

        if not isinstance(capabilities, list):
            raise ValueError("Capabilities must be a list.")

        if not all(
            isinstance(item, str) and item.strip()
            for item in capabilities
        ):
            raise ValueError(
                "Every capability must be a non-empty string."
            )

        created_at = datetime.now(
            timezone.utc
        ).isoformat(timespec="seconds")

        # "with" commits on success and rolls back on failure. Without the
        # rollback a refused duplicate would leave this connection holding a
        # write lock on a file the permission manager shares.
        try:
            with self.connection:
                cursor = self.connection.execute(
                    """
                    INSERT INTO agents (
                        name,
                        department,
                        role,
                        description,
                        capabilities,
                        created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        name,
                        department,
                        role,
                        description.strip(),
                        json.dumps(capabilities),
                        created_at
                    )
                )

        except sqlite3.IntegrityError as exc:
            raise ValueError(
                "An agent with that name already exists."
            ) from exc

        return cursor.lastrowid

    def get_agent(self, agent_id):
        """Retrieve an agent by ID."""

        row = self.connection.execute(
            "SELECT * FROM agents WHERE id = ?",
            (agent_id,)
        ).fetchone()

        return self._format_agent(row) if row else None

    def list_agents(self, department=None, status=None):
        """Retrieve registered agents."""

        query = "SELECT * FROM agents WHERE 1=1"
        parameters = []

        if department:
            query += " AND department = ?"
            parameters.append(department)

        if status:
            query += " AND status = ?"
            parameters.append(status)

        query += " ORDER BY id"

        rows = self.connection.execute(
            query, parameters
        ).fetchall()

        return [self._format_agent(row) for row in rows]

    def update_status(self, agent_id, status):
        """Update an agent's status."""

        valid_statuses = [
            "active", "paused", "retired"
        ]

        if status not in valid_statuses:
            raise ValueError("Invalid agent status.")

        cursor = self.connection.execute(
            """
            UPDATE agents
            SET status = ?
            WHERE id = ?
            """,
            (status, agent_id)
        )

        self.connection.commit()

        return cursor.rowcount > 0

    def _format_agent(self, row):
        """Convert a database record into a Python dictionary."""

        agent = dict(row)
        agent["capabilities"] = json.loads(
            agent["capabilities"]
        )

        return agent

    def close(self):
        """Close the database connection."""

        self.connection.close()

