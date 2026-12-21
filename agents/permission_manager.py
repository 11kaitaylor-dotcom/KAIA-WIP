
"""
KAIA Permission Manager

Enforces agent permissions and records permission changes.

Who can change what
-------------------
CEO    Signs a grant for any single permission change. The one exception is
       the management permission, which is never given to staff.
KAIA   Holds no authority of her own. She can grant or revoke a permission
       only while the CEO has delegated that permission to her with a signed,
       expiring delegation, and only if it is one of the permissions KAIA is
       allowed to delegate at all. She can revoke only what she granted.
Staff  Hold what they were granted and nothing else. They cannot grant.

Permissions KAIA grants end when the delegation that allowed them ends: they
expire with it, and are withdrawn at once if the CEO revokes it.
"""

import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path

from agents.permissions import (
    KAIA_DELEGABLE_PERMISSIONS,
    KAIA_MANAGEMENT_PERMISSIONS,
    PERMISSION_CATALOG,
)
from agents.authority_manager import AuthorityManager, AuthorityError

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)


class _Denied(Exception):
    """Internal: a KAIA action refused for lack of authority."""


class PermissionManager:
    """Manages agent permissions and authority."""

    def __init__(
        self,
        db_path=None,
        grant_public_key=None,
        clock=time.time,
    ):

        if db_path is None:
            db_path = Path(__file__).with_name("kaia_agents.db")

        if grant_public_key is not None and not isinstance(
            grant_public_key,
            Ed25519PublicKey,
        ):
            raise TypeError("A valid Ed25519 public key is required.")

        self.grant_public_key = grant_public_key
        self._clock = clock
        self.connection = sqlite3.connect(str(db_path))
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys = ON")

        self._initialise()

    def _initialise(self):
        """Create permission, delegation and audit tables."""

        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS agent_permissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_id INTEGER NOT NULL,
                permission TEXT NOT NULL,
                granted_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                delegation_id INTEGER,
                expires_at REAL,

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
                created_at TEXT NOT NULL,
                delegation_id INTEGER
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

            CREATE TABLE IF NOT EXISTS delegations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                permission TEXT NOT NULL,
                delegated_by TEXT NOT NULL,
                grant_id TEXT NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                revoked_at REAL
            );

            CREATE TABLE IF NOT EXISTS delegation_grant_usage (
                grant_id TEXT PRIMARY KEY,
                action TEXT NOT NULL,
                permission TEXT NOT NULL,
                consumed_by TEXT NOT NULL,
                consumed_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS delegation_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                delegation_id INTEGER,
                permission TEXT NOT NULL,
                action TEXT NOT NULL,
                performed_by TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
        """)

        # Databases created before delegation existed lack these columns.
        self._add_column_if_missing(
            "agent_permissions", "delegation_id", "INTEGER"
        )
        self._add_column_if_missing(
            "agent_permissions", "expires_at", "REAL"
        )
        self._add_column_if_missing(
            "permission_audit", "delegation_id", "INTEGER"
        )

        self.connection.commit()

    def _add_column_if_missing(self, table, column, definition):
        """Add a column to an older database. Names are internal constants."""

        columns = {
            row["name"]
            for row in self.connection.execute(
                f"PRAGMA table_info({table})"
            )
        }

        if column not in columns:
            self.connection.execute(
                f"ALTER TABLE {table} ADD COLUMN {column} {definition}"
            )

    @staticmethod
    def _now_iso():
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    def _validate_permission(self, permission):
        """Ensure the permission exists in the catalogue."""

        if (
            not isinstance(permission, str)
            or permission not in PERMISSION_CATALOG
        ):
            raise ValueError("Unknown permission.")

    def _agent_exists(self, agent_id):
        """Check whether the target agent exists."""

        row = self.connection.execute(
            "SELECT id FROM agents WHERE id = ?",
            (agent_id,),
        ).fetchone()

        return row is not None

    def _drop_lapsed(self, agent_id, permission):
        """
        Remove a permission row whose delegation window has closed.

        Runs inside the caller's transaction, so that a lapsed row never
        blocks a fresh grant. The removal is audited.
        """

        rows = self.connection.execute(
            """
            SELECT id, delegation_id
            FROM agent_permissions
            WHERE agent_id = ?
                AND permission = ?
                AND expires_at IS NOT NULL
                AND expires_at <= ?
            """,
            (agent_id, permission, self._clock()),
        ).fetchall()

        for row in rows:
            self.connection.execute(
                "DELETE FROM agent_permissions WHERE id = ?",
                (row["id"],),
            )

            self.connection.execute(
                """
                INSERT INTO permission_audit (
                    agent_id, permission, action,
                    performed_by, created_at, delegation_id
                )
                VALUES (?, ?, 'expired', 'system', ?, ?)
                """,
                (
                    agent_id,
                    permission,
                    self._now_iso(),
                    row["delegation_id"],
                ),
            )

    # CEO permission grants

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

        if (
            action == "grant_permission"
            and permission in KAIA_MANAGEMENT_PERMISSIONS
        ):
            raise AuthorityError(
                "This permission is reserved for KAIA's own management "
                "authority and cannot be granted to staff."
            )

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

            self._drop_lapsed(agent_id, permission)

            existing = self.connection.execute(
                """
                SELECT id, delegation_id FROM agent_permissions
                WHERE agent_id = ? AND permission = ?
                """,
                (agent_id, permission),
            ).fetchone()

            if action == "grant_permission" and existing:
                if existing["delegation_id"] is not None:
                    raise AuthorityError(
                        "This permission is already held through KAIA's "
                        "delegation. Revoke it before granting directly."
                    )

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

    # CEO delegation of authority to KAIA

    def _apply_delegation_grant(self, grant, action, permission):
        """Atomically consume a CEO delegation grant and apply it."""

        if self.grant_public_key is None:
            raise PermissionError(
                "No trusted authority public key configured."
            )

        self._validate_permission(permission)

        if (
            action == "delegate_permission"
            and permission not in KAIA_DELEGABLE_PERMISSIONS
        ):
            raise AuthorityError(
                "Only KAIA-delegable permissions "
                "can be delegated to KAIA."
            )

        with self.connection:

            self.connection.execute("BEGIN IMMEDIATE")

            payload = AuthorityManager.verify_delegation_grant(
                grant,
                self.grant_public_key,
                action,
                permission,
            )

            used_grant = self.connection.execute(
                """
                SELECT grant_id FROM delegation_grant_usage
                WHERE grant_id = ?
                """,
                (payload["grant_id"],),
            ).fetchone()

            if used_grant:
                raise AuthorityError(
                    "This authority grant has already been consumed."
                )

            now = self._clock()

            if action == "delegate_permission":
                self._consume_delegation_grant(payload, action, permission)

                cursor = self.connection.execute(
                    """
                    INSERT INTO delegations (
                        permission,
                        delegated_by,
                        grant_id,
                        created_at,
                        expires_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        permission,
                        payload["principal"],
                        payload["grant_id"],
                        now,
                        now + payload["duration"],
                    ),
                )

                self._audit_delegation(
                    cursor.lastrowid,
                    permission,
                    "delegated",
                    payload["principal"],
                    f"for {payload['duration']} seconds",
                )

                return cursor.lastrowid

            # revoke_delegation: ends every delegation still in force
            delegations = self.connection.execute(
                """
                SELECT id FROM delegations
                WHERE permission = ?
                    AND revoked_at IS NULL
                    AND expires_at > ?
                """,
                (permission, now),
            ).fetchall()

            if not delegations:
                return {
                    "delegations_revoked": 0,
                    "permissions_withdrawn": 0,
                }

            self._consume_delegation_grant(payload, action, permission)

            withdrawn = 0

            for delegation in delegations:
                delegation_id = delegation["id"]

                self.connection.execute(
                    "UPDATE delegations SET revoked_at = ? WHERE id = ?",
                    (now, delegation_id),
                )

                held = self.connection.execute(
                    """
                    SELECT id, agent_id FROM agent_permissions
                    WHERE delegation_id = ?
                    """,
                    (delegation_id,),
                ).fetchall()

                for row in held:
                    self.connection.execute(
                        "DELETE FROM agent_permissions WHERE id = ?",
                        (row["id"],),
                    )

                    self.connection.execute(
                        """
                        INSERT INTO permission_audit (
                            agent_id, permission, action,
                            performed_by, created_at, delegation_id
                        )
                        VALUES (?, ?, 'revoked', ?, ?, ?)
                        """,
                        (
                            row["agent_id"],
                            permission,
                            payload["principal"],
                            self._now_iso(),
                            delegation_id,
                        ),
                    )

                    withdrawn += 1

                self._audit_delegation(
                    delegation_id,
                    permission,
                    "delegation_revoked",
                    payload["principal"],
                    f"{len(held)} staff permission(s) withdrawn",
                )

            return {
                "delegations_revoked": len(delegations),
                "permissions_withdrawn": withdrawn,
            }

    def _consume_delegation_grant(self, payload, action, permission):
        try:
            self.connection.execute(
                """
                INSERT INTO delegation_grant_usage (
                    grant_id, action, permission,
                    consumed_by, consumed_at
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    payload["grant_id"],
                    action,
                    permission,
                    payload["principal"],
                    self._now_iso(),
                ),
            )

        except sqlite3.IntegrityError as exc:
            raise AuthorityError(
                "This authority grant has already been consumed."
            ) from exc

    def _audit_delegation(
        self,
        delegation_id,
        permission,
        action,
        performed_by,
        detail="",
    ):
        self.connection.execute(
            """
            INSERT INTO delegation_audit (
                delegation_id, permission, action,
                performed_by, detail, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                delegation_id,
                permission,
                action,
                performed_by,
                detail,
                self._now_iso(),
            ),
        )

    def delegate_permission(self, permission, grant):
        """
        Give KAIA authority to grant one permission, using a CEO grant.

        Returns the new delegation's ID.
        """

        return self._apply_delegation_grant(
            grant,
            "delegate_permission",
            permission,
        )

    def revoke_delegation(self, permission, grant):
        """
        Take that authority back, using a CEO grant.

        Every staff permission KAIA granted under it is withdrawn at once.
        Returns how many delegations and staff permissions were ended. If
        nothing is delegated, nothing happens and the grant is not used up.
        """

        return self._apply_delegation_grant(
            grant,
            "revoke_delegation",
            permission,
        )

    # KAIA granting and revoking within her delegation

    def kaia_grant_permission(self, agent_id, permission):
        """
        Grant a permission to a staff member as KAIA.

        Needs an active CEO delegation for exactly this permission. Returns
        False if the agent already holds it.
        """

        return self._kaia_change("grant_permission", agent_id, permission)

    def kaia_revoke_permission(self, agent_id, permission):
        """
        Revoke a permission KAIA granted, as KAIA.

        Needs an active CEO delegation for this permission. A permission the
        CEO granted directly can only be revoked by the CEO. Returns False
        if the agent does not hold it.
        """

        return self._kaia_change("revoke_permission", agent_id, permission)

    def _active_delegation(self, permission):
        return self.connection.execute(
            """
            SELECT * FROM delegations
            WHERE permission = ?
                AND revoked_at IS NULL
                AND expires_at > ?
            ORDER BY expires_at DESC
            LIMIT 1
            """,
            (permission, self._clock()),
        ).fetchone()

    def _kaia_change(self, action, agent_id, permission):
        self._validate_permission(permission)

        if type(agent_id) is not int or agent_id <= 0:
            raise ValueError("Invalid agent ID.")

        try:
            with self.connection:

                self.connection.execute("BEGIN IMMEDIATE")

                if not self._agent_exists(agent_id):
                    raise ValueError("Agent does not exist.")

                if permission in KAIA_MANAGEMENT_PERMISSIONS:
                    raise _Denied(
                        "Reserved for KAIA's own management authority."
                    )

                if permission not in KAIA_DELEGABLE_PERMISSIONS:
                    raise _Denied("Reserved to the CEO.")

                delegation = self._active_delegation(permission)

                if delegation is None:
                    raise _Denied(
                        "No active CEO delegation covers this permission."
                    )

                self._drop_lapsed(agent_id, permission)

                existing = self.connection.execute(
                    """
                    SELECT id, granted_by FROM agent_permissions
                    WHERE agent_id = ? AND permission = ?
                    """,
                    (agent_id, permission),
                ).fetchone()

                if action == "grant_permission":

                    if existing:
                        return False

                    self.connection.execute(
                        """
                        INSERT INTO agent_permissions (
                            agent_id, permission, granted_by,
                            created_at, delegation_id, expires_at
                        )
                        VALUES (?, ?, 'KAIA', ?, ?, ?)
                        """,
                        (
                            agent_id,
                            permission,
                            self._now_iso(),
                            delegation["id"],
                            delegation["expires_at"],
                        ),
                    )

                    audit_action = "granted"

                else:

                    if not existing:
                        return False

                    if existing["granted_by"] != "KAIA":
                        raise _Denied(
                            "Granted by the CEO. Only the CEO can revoke it."
                        )

                    self.connection.execute(
                        "DELETE FROM agent_permissions WHERE id = ?",
                        (existing["id"],),
                    )

                    audit_action = "revoked"

                self.connection.execute(
                    """
                    INSERT INTO permission_audit (
                        agent_id, permission, action,
                        performed_by, created_at, delegation_id
                    )
                    VALUES (?, ?, ?, 'KAIA', ?, ?)
                    """,
                    (
                        agent_id,
                        permission,
                        audit_action,
                        self._now_iso(),
                        delegation["id"],
                    ),
                )

        except _Denied as denied:
            # The refused attempt is recorded after the rollback, so the
            # record survives the error.
            with self.connection:
                self._audit_delegation(
                    None,
                    permission,
                    "denied",
                    "KAIA",
                    f"{action} for agent {agent_id}: {denied}",
                )

            raise AuthorityError(str(denied)) from None

        return True

    # Reading state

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
                AND (ap.expires_at IS NULL OR ap.expires_at > ?)
            """,
            (agent_id, permission, self._clock()),
        ).fetchone()

        return row is not None

    def list_permissions(self, agent_id):
        """List permissions currently granted to an agent."""

        if not self._agent_exists(agent_id):
            raise ValueError("Agent does not exist.")

        rows = self.connection.execute(
            """
            SELECT permission, granted_by, created_at,
                   delegation_id, expires_at
            FROM agent_permissions
            WHERE agent_id = ?
                AND (expires_at IS NULL OR expires_at > ?)
            ORDER BY permission
            """,
            (agent_id, self._clock()),
        ).fetchall()

        return [dict(row) for row in rows]

    def list_delegations(self, active_only=True):
        """List the authority the CEO has delegated to KAIA."""

        query = "SELECT * FROM delegations"
        parameters = []

        if active_only:
            query += " WHERE revoked_at IS NULL AND expires_at > ?"
            parameters.append(self._clock())

        query += " ORDER BY id"

        rows = self.connection.execute(
            query,
            parameters,
        ).fetchall()

        return [dict(row) for row in rows]

    def get_delegation_audit(self):
        """Retrieve delegation history, including refused attempts."""

        rows = self.connection.execute(
            "SELECT * FROM delegation_audit ORDER BY id DESC"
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

