import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from agents.authentication import AuthenticationManager
from agents.authority_manager import AuthorityError, AuthorityManager
from agents.manager import AgentManager
from agents.permission_manager import PermissionManager
from tests.helpers import issue_grant

PERMISSION = "research.web"


class AuthorityGrantTests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        db_path = Path(temp.name) / "kaia.db"

        self.ceo_key = Ed25519PrivateKey.generate()

        self.agents = AgentManager(db_path=db_path)
        self.addCleanup(self.agents.close)

        self.authentication = AuthenticationManager(
            self.ceo_key.public_key(),
            db_path=Path(temp.name) / "authentication.db",
        )
        self.addCleanup(self.authentication.close)

        self.authority = AuthorityManager(
            self.authentication,
            Ed25519PrivateKey.generate(),
        )

        self.permissions = PermissionManager(
            db_path=db_path,
            grant_public_key=self.authority.public_key,
        )
        self.addCleanup(self.permissions.close)

        self.agent_id = self.agents.register_agent(
            "Test Research Staff",
            "Research",
            "Research Specialist",
        )

    def grant(self, action, permission=PERMISSION):
        return issue_grant(
            self.authentication,
            self.authority,
            self.ceo_key,
            self.agent_id,
            action,
            permission,
        )

    def give_permission(self):
        return self.permissions.grant_permission(
            self.agent_id,
            PERMISSION,
            self.grant("grant_permission"),
        )

    def test_grant_activates_the_permission(self):
        self.assertFalse(
            self.permissions.check_permission(self.agent_id, PERMISSION)
        )

        self.assertTrue(self.give_permission())

        self.assertTrue(
            self.permissions.check_permission(self.agent_id, PERMISSION)
        )

    def test_grant_cannot_be_replayed(self):
        grant = self.grant("grant_permission")

        self.permissions.grant_permission(
            self.agent_id,
            PERMISSION,
            grant,
        )

        with self.assertRaises(AuthorityError):
            self.permissions.grant_permission(
                self.agent_id,
                PERMISSION,
                grant,
            )

    def test_grant_is_audited(self):
        self.give_permission()

        audit = self.permissions.get_audit_log(self.agent_id)

        self.assertEqual(len(audit), 1)
        self.assertEqual(audit[0]["action"], "granted")
        self.assertEqual(audit[0]["permission"], PERMISSION)
        self.assertEqual(audit[0]["performed_by"], "CEO")

    def test_revoke_deactivates_the_permission(self):
        self.give_permission()

        result = self.permissions.revoke_permission(
            self.agent_id,
            PERMISSION,
            self.grant("revoke_permission"),
        )

        self.assertTrue(result)
        self.assertFalse(
            self.permissions.check_permission(self.agent_id, PERMISSION)
        )

    def test_revoke_is_audited(self):
        self.give_permission()

        self.permissions.revoke_permission(
            self.agent_id,
            PERMISSION,
            self.grant("revoke_permission"),
        )

        audit = self.permissions.get_audit_log(self.agent_id)

        self.assertEqual(len(audit), 2)
        self.assertEqual(audit[0]["action"], "revoked")
        self.assertEqual(audit[1]["action"], "granted")

    def test_revoke_cannot_be_replayed(self):
        self.give_permission()

        revoke_grant = self.grant("revoke_permission")

        self.permissions.revoke_permission(
            self.agent_id,
            PERMISSION,
            revoke_grant,
        )

        with self.assertRaises(AuthorityError):
            self.permissions.revoke_permission(
                self.agent_id,
                PERMISSION,
                revoke_grant,
            )

    def test_failed_grant_does_not_consume_the_grant(self):
        rollback_grant = self.grant("grant_permission", "files.read")

        # Make the permission insert fail part-way through the transaction.
        self.permissions.connection.execute(
            """
            CREATE TRIGGER reject_files_read
            BEFORE INSERT ON agent_permissions
            WHEN NEW.permission = 'files.read'
            BEGIN
                SELECT RAISE(ABORT, 'Simulated database failure');
            END;
            """
        )
        self.permissions.connection.commit()

        with self.assertRaises(sqlite3.DatabaseError):
            self.permissions.grant_permission(
                self.agent_id,
                "files.read",
                rollback_grant,
            )

        usage = self.permissions.connection.execute(
            """
            SELECT grant_id
            FROM authority_grant_usage
            WHERE grant_id = ?
            """,
            (rollback_grant["payload"]["grant_id"],),
        ).fetchone()

        self.assertIsNone(usage)
        self.assertFalse(
            self.permissions.check_permission(self.agent_id, "files.read")
        )


if __name__ == "__main__":
    unittest.main()
