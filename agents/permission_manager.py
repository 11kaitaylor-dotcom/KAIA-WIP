
"""
KAIA Permission Manager

Enforces agent permissions and records permission changes.
"""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from agents.permissions import (
    PERMISSION_CATALOG,
    KAIA_DELEGABLE_PERMISSIONS,
)
from agents.authority import AuthorityContext

class PermissionManager:
    """Manages agent permissions and authority."""

    def __init__(self, db_path=None):

        if db_path is None:
            db_path = Path(__file__).with_name(
                "kaia_agents.db"
            )

        self.connection = sqlite3.connect(str(db_path))
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys = ON")

        self._initialise()

    def _initialise(self):
        """Create permission and audit tables."""

        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS agent_permissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_id INTEGER NOT NULL,
                permission TEXT NOT NULL,
                granted_by TEXT NOT NULL,
                created_at TEXT NOT NULL,

                FOREIGN KEY (agent_id)
                    REFERENCES agents(id),

                UNIQUE (agent_id, permission)
            );

            CREATE TABLE IF NOT EXISTS permission_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_id INTEGER NOT NULL,
                permission TEXT NOT NULL,
                action TEXT NOT NULL,
                performed_by TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
        """)

        self.connection.commit()

    def _validate_authority(self, authority, permission):
        """Validate authority to manage a permission."""

        if not isinstance(authority, AuthorityContext):
            raise PermissionError(
                "A valid authority context is required."
            )

        if not authority.can_manage_permissions():
            raise PermissionError(
                "This authority cannot manage permissions."
            )

        if not authority.can_delegate(permission):
            raise PermissionError(
                "This authority cannot delegate this permission."
            )

    def _validate_permission(self, permission):
        """Ensure the permission exists in the catalogue."""

        if permission not in PERMISSION_CATALOG:
            raise ValueError("Unknown permission.")

    def _agent_exists(self, agent_id):
        """Check whether the target agent exists."""

        row = self.connection.execute(
            "SELECT id FROM agents WHERE id = ?",
            (agent_id,)
        ).fetchone()

        return row is not None

    def grant_permission(self, agent_id, permission, authority):
        """Grant a permission to an agent."""

        self._validate_permission(permission)
        self._validate_authority(authority, permission)

        if not self._agent_exists(agent_id):
            raise ValueError("Agent does not exist.")

        existing = self.connection.execute(
            """
            SELECT id FROM agent_permissions
            WHERE agent_id = ? AND permission = ?
            """,
            (agent_id, permission)
        ).fetchone()

        if existing:
            return False

        created_at = datetime.now(
            timezone.utc
        ).isoformat(timespec="seconds")

        with self.connection:
            self.connection.execute(
                """
                INSERT INTO agent_permissions (
                    agent_id,
                    permission,
                    granted_by,
                    created_at
                )
                VALUES (?, ?, ?, ?)
                """,
                (
                    agent_id,
                    permission,
                    authority.principal,
                    created_at
                )
            )

            self.connection.execute(
                """
                INSERT INTO permission_audit (
                    agent_id,
                    permission,
                    action,
                    performed_by,
                    created_at
                )
                VALUES (?, ?, 'granted', ?, ?)
                """,
                (
                    agent_id,
                    permission,
                    authority.principal,
                    created_at
                )
            )

        return True

    def revoke_permission(
        self,
        agent_id,
        permission,
        authority
    ):
        """Revoke an existing permission."""

        self._validate_permission(permission)
        self._validate_authority(authority, permission)

        if not self._agent_exists(agent_id):
            raise ValueError("Agent does not exist.")

        existing = self.connection.execute(
            """
            SELECT id FROM agent_permissions
            WHERE agent_id = ? AND permission = ?
            """,
            (agent_id, permission)
        ).fetchone()

        if not existing:
            return False

        created_at = datetime.now(
            timezone.utc
        ).isoformat(timespec="seconds")

        with self.connection:
            self.connection.execute(
                """
                DELETE FROM agent_permissions
                WHERE agent_id = ? AND permission = ?
                """,
                (agent_id, permission)
            )

            self.connection.execute(
                """
                INSERT INTO permission_audit (
                    agent_id,
                    permission,
                    action,
                    performed_by,
                    created_at
                )
                VALUES (?, ?, 'revoked', ?, ?)
                """,
                (
                    agent_id,
                    permission,
                    authority.principal,
                    created_at
                )
            )

        return True

    def check_permission(self, agent_id, permission):
        """Check whether an active agent has permission."""

        self._validate_permission(permission)

        row = self.connection.execute(
            """
            SELECT ap.id
            FROM agent_permissions ap
            JOIN agents a ON a.id = ap.agent_id
            WHERE ap.agent_id = ?
              AND ap.permission = ?
              AND a.status = 'active'
            """,
            (agent_id, permission)
        ).fetchone()

        return row is not None

    def list_permissions(self, agent_id):
        """List permissions currently granted to an agent."""

        if not self._agent_exists(agent_id):
            raise ValueError("Agent does not exist.")

        rows = self.connection.execute(
            """
            SELECT permission, granted_by, created_at
            FROM agent_permissions
            WHERE agent_id = ?
            ORDER BY permission
            """,
            (agent_id,)
        ).fetchall()

        return [dict(row) for row in rows]

    def get_audit_log(self, agent_id=None):
        """Retrieve permission change history."""

        query = "SELECT * FROM permission_audit"
        parameters = []

        if agent_id is not None:
            query += " WHERE agent_id = ?"
            parameters.append(agent_id)

        query += " ORDER BY id DESC"

        rows = self.connection.execute(
            query, parameters
        ).fetchall()

        return [dict(row) for row in rows]

    def close(self):
        """Close the database connection."""

        self.connection.close()

