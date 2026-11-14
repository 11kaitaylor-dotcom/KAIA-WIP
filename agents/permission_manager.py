
"""
KAIA Permission Manager

Enforces agent permissions and records permission changes.
"""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from agents.permissions import PERMISSION_CATALOG
from agents.authority_manager import AuthorityManager, AuthorityError

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)


class PermissionManager:
    """Manages agent permissions and authority."""

    def __init__(self, db_path=None, grant_public_key=None):

        if db_path is None:
            db_path = Path(__file__).with_name("kaia_agents.db")

        if grant_public_key is not None and not isinstance(
            grant_public_key,
            Ed25519PublicKey,
        ):
            raise TypeError("A valid Ed25519 public key is required.")

        self.grant_public_key = grant_public_key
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

            CREATE TABLE IF NOT EXISTS authority_grant_usage (
                grant_id TEXT PRIMARY KEY,
                action TEXT NOT NULL,
                agent_id INTEGER NOT NULL,
                permission TEXT NOT NULL,
                consumed_by TEXT NOT NULL,
                consumed_at TEXT NOT NULL,

                FOREIGN KEY (agent_id)
                    REFERENCES agents(id)
            );
        """)

        self.connection.commit()

    def _validate_permission(self, permission):
        """Ensure the permission exists in the catalogue."""

        if permission not in PERMISSION_CATALOG:
            raise ValueError("Unknown permission.")

    def _agent_exists(self, agent_id):
        """Check whether the target agent exists."""

        row = self.connection.execute(
            "SELECT id FROM agents WHERE id = ?",
            (agent_id,),
        ).fetchone()

        return row is not None

    def _apply_authority_grant(
        self,
        grant,
        action,
        agent_id,
        permission,
    ):
        """Atomically consume a CEO grant and change a permission."""

        if self.grant_public_key is None:
            raise PermissionError(
                "No trusted authority public key configured."
            )

        self._validate_permission(permission)

        if action not in ("grant_permission", "revoke_permission"):
            raise ValueError("Invalid permission action.")

        with self.connection:

            self.connection.execute("BEGIN IMMEDIATE")

            AuthorityManager.verify_grant(
                grant,
                self.grant_public_key,
                action,
                agent_id,
                permission,
            )

            if not self._agent_exists(agent_id):
                raise ValueError("Agent does not exist.")

            payload = grant["payload"]

            used_grant = self.connection.execute(
                """
                SELECT grant_id FROM authority_grant_usage
                WHERE grant_id = ?
                """,
                (payload["grant_id"],),
            ).fetchone()

            if used_grant:
                raise AuthorityError(
                    "This authority grant has already been consumed."
                )

            existing = self.connection.execute(
                """
                SELECT id FROM agent_permissions
                WHERE agent_id = ? AND permission = ?
                """,
                (agent_id, permission),
            ).fetchone()

            if action == "grant_permission" and existing:
                return False

            if action == "revoke_permission" and not existing:
                return False

            consumed_at = datetime.now(
                timezone.utc
            ).isoformat(timespec="seconds")

            try:
                self.connection.execute(
                    """
                    INSERT INTO authority_grant_usage (
                        grant_id,
                        action,
                        agent_id,
                        permission,
                        consumed_by,
                        consumed_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        payload["grant_id"],
                        action,
                        agent_id,
                        permission,
                        payload["principal"],
                        consumed_at,
                    ),
                )

            except sqlite3.IntegrityError as exc:
                raise AuthorityError(
                    "This authority grant has already been consumed."
                ) from exc

            if action == "grant_permission":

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
                        payload["principal"],
                        consumed_at,
                    ),
                )

                audit_action = "granted"

            else:

                self.connection.execute(
                    """
                    DELETE FROM agent_permissions
                    WHERE agent_id = ? AND permission = ?
                    """,
                    (agent_id, permission),
                )

                audit_action = "revoked"

            self.connection.execute(
                """
                INSERT INTO permission_audit (
                    agent_id,
                    permission,
                    action,
                    performed_by,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    agent_id,
                    permission,
                    audit_action,
                    payload["principal"],
                    consumed_at,
                ),
            )

        return True

    def grant_permission(self, agent_id, permission, grant):
        """Grant a permission using a signed CEO authority grant."""

        return self._apply_authority_grant(
            grant,
            "grant_permission",
            agent_id,
            permission,
        )

    def revoke_permission(self, agent_id, permission, grant):
        """Revoke a permission using a signed CEO authority grant."""

        return self._apply_authority_grant(
            grant,
            "revoke_permission",
            agent_id,
            permission,
        )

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
            (agent_id, permission),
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
            (agent_id,),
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
            query,
            parameters,
        ).fetchall()

        return [dict(row) for row in rows]

    def close(self):
        """Close the database connection."""

        self.connection.close()

