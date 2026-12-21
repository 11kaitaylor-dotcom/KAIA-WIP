import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from agents.authentication import AuthenticationManager
from agents.authority_manager import AuthorityError, AuthorityManager
from core.engine import KAIAEngine
from tests.helpers import (
    FakeClock,
    isolated_engine_databases,
    issue_delegation_grant,
    quiet,
)

PERMISSION = "research.web"
HOUR = 3600


def example_tool():
    return "TOOL EXECUTED THROUGH KAIA"


class EngineDelegationTests(unittest.TestCase):
    """
    The whole path: the CEO delegates, KAIA grants, staff use a tool, the
    CEO takes the delegation back and the staff member is stopped.
    """

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        temp_path = Path(temp.name)

        patch = isolated_engine_databases(temp_path)
        patch.__enter__()
        self.addCleanup(patch.__exit__, None, None, None)

        self.clock = FakeClock()
        self.ceo_key = Ed25519PrivateKey.generate()

        self.authentication = AuthenticationManager(
            self.ceo_key.public_key(),
            db_path=temp_path / "authentication.db",
        )
        self.addCleanup(self.authentication.close)

        self.authority = AuthorityManager(
            self.authentication,
            Ed25519PrivateKey.generate(),
        )

        self.kaia = KAIAEngine(
            agent_db_path=temp_path / "agents.db",
            grant_public_key=self.authority.public_key,
            tool_audit_db_path=temp_path / "tool_audit.db",
            clock=self.clock,
        )

        with quiet():
            self.kaia.start()

        self.addCleanup(self.stop_engine)

        self.staff_id = self.kaia.agents.register_agent(
            "Delegation Test Staff",
            "Research",
            "Research Specialist",
        )
        self.session = self.kaia.open_agent_session(self.staff_id)

        self.kaia.tool_registry.register_tool(
            "example",
            example_tool,
            PERMISSION,
            "Test tool",
        )

    def stop_engine(self):
        if self.kaia.running:
            with quiet():
                self.kaia.stop()

    def grant(self, action, permission=PERMISSION, duration=None):
        return issue_delegation_grant(
            self.authentication,
            self.authority,
            self.ceo_key,
            action,
            permission,
            duration,
        )

    def delegate(self, permission=PERMISSION, duration=HOUR):
        return self.kaia.delegate_permission_to_kaia(
            permission,
            self.grant("delegate_permission", permission, duration),
        )

    def run_tool(self):
        return self.kaia.execute_tool(self.session, "example")

    def test_tool_is_blocked_before_any_delegation(self):
        with self.assertRaises(PermissionError):
            self.run_tool()

    def test_delegating_alone_does_not_unlock_the_tool(self):
        self.delegate()

        with self.assertRaises(PermissionError):
            self.run_tool()

    def test_full_path_from_delegation_to_tool_and_back_to_blocked(self):
        self.delegate()

        self.assertTrue(
            self.kaia.kaia_grant_permission(self.staff_id, PERMISSION)
        )
        self.assertEqual(self.run_tool(), "TOOL EXECUTED THROUGH KAIA")

        result = self.kaia.revoke_kaia_delegation(
            PERMISSION,
            self.grant("revoke_delegation"),
        )

        self.assertEqual(
            result,
            {"delegations_revoked": 1, "permissions_withdrawn": 1},
        )

        with self.assertRaises(PermissionError):
            self.run_tool()

        outcomes = [
            entry["outcome"]
            for entry in self.kaia.tool_audit.list_entries()
        ]

        self.assertIn("success", outcomes)
        self.assertIn("denied", outcomes)

    def test_tool_stops_working_when_the_delegation_expires(self):
        self.delegate(duration=HOUR)
        self.kaia.kaia_grant_permission(self.staff_id, PERMISSION)

        self.assertEqual(self.run_tool(), "TOOL EXECUTED THROUGH KAIA")

        self.clock.advance(HOUR)

        with self.assertRaises(PermissionError):
            self.run_tool()

    def test_kaia_cannot_grant_what_was_not_delegated(self):
        with self.assertRaises(AuthorityError):
            self.kaia.kaia_grant_permission(self.staff_id, PERMISSION)

        with self.assertRaises(PermissionError):
            self.run_tool()

        audit = self.kaia.get_delegation_audit()

        self.assertEqual(audit[0]["action"], "denied")
        self.assertEqual(audit[0]["performed_by"], "KAIA")

    def test_kaia_revokes_through_the_engine(self):
        self.delegate()
        self.kaia.kaia_grant_permission(self.staff_id, PERMISSION)

        self.assertTrue(
            self.kaia.kaia_revoke_permission(self.staff_id, PERMISSION)
        )

        with self.assertRaises(PermissionError):
            self.run_tool()

    def test_engine_lists_delegations_and_their_permissions(self):
        self.delegate()
        self.kaia.kaia_grant_permission(self.staff_id, PERMISSION)

        delegations = self.kaia.list_delegations()

        self.assertEqual(len(delegations), 1)
        self.assertEqual(delegations[0]["permission"], PERMISSION)

        held = self.kaia.get_agent_permissions(self.staff_id)

        self.assertEqual(held[0]["granted_by"], "KAIA")
        self.assertEqual(
            held[0]["delegation_id"], delegations[0]["id"]
        )

        history = self.kaia.get_permission_audit(self.staff_id)

        self.assertEqual(history[0]["performed_by"], "KAIA")

    def test_a_paused_agent_cannot_use_a_kaia_grant(self):
        self.delegate()
        self.kaia.kaia_grant_permission(self.staff_id, PERMISSION)

        self.kaia.update_agent_status(self.staff_id, "paused")

        with self.assertRaises(PermissionError):
            self.run_tool()

    def test_delegation_methods_need_a_running_engine(self):
        grant = self.grant("delegate_permission", PERMISSION, HOUR)

        with quiet():
            self.kaia.stop()

        calls = (
            lambda: self.kaia.delegate_permission_to_kaia(
                PERMISSION, grant
            ),
            lambda: self.kaia.revoke_kaia_delegation(PERMISSION, grant),
            lambda: self.kaia.kaia_grant_permission(1, PERMISSION),
            lambda: self.kaia.kaia_revoke_permission(1, PERMISSION),
            lambda: self.kaia.list_delegations(),
            lambda: self.kaia.get_delegation_audit(),
        )

        for call in calls:
            with self.assertRaises(RuntimeError):
                call()


if __name__ == "__main__":
    unittest.main()
