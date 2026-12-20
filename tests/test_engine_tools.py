import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from agents.authentication import AuthenticationManager
from agents.authority_manager import AuthorityManager
from agents.sessions import SessionError
from core.engine import KAIAEngine
from tests.helpers import isolated_engine_databases, issue_grant, quiet

PERMISSION = "research.web"


def example_tool():
    return "TOOL EXECUTED THROUGH KAIA"


class EngineToolTests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        temp_path = Path(temp.name)

        patch = isolated_engine_databases(temp_path)
        patch.__enter__()
        self.addCleanup(patch.__exit__, None, None, None)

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
        )

        with quiet():
            self.kaia.start()

        self.addCleanup(self.stop_engine)

        self.staff_id = self.kaia.agents.register_agent(
            "Engine Integration Test Staff",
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

    def grant(self, action):
        return issue_grant(
            self.authentication,
            self.authority,
            self.ceo_key,
            self.staff_id,
            action,
            PERMISSION,
        )

    def give_permission(self):
        self.kaia.permissions.grant_permission(
            self.staff_id,
            PERMISSION,
            self.grant("grant_permission"),
        )

    def outcomes(self):
        return [
            entry["outcome"]
            for entry in self.kaia.tool_audit.list_entries()
        ]

    # Tool execution through the engine

    def test_registered_tool_is_listed_without_its_function(self):
        self.assertEqual(
            self.kaia.list_tools(),
            [
                {
                    "name": "example",
                    "required_permission": PERMISSION,
                    "description": "Test tool",
                }
            ],
        )

    def test_unauthorised_execution_is_blocked(self):
        with self.assertRaises(PermissionError):
            self.kaia.execute_tool(self.session, "example")

    def test_authorised_execution_runs_and_is_audited(self):
        self.give_permission()

        result = self.kaia.execute_tool(self.session, "example")

        self.assertEqual(result, "TOOL EXECUTED THROUGH KAIA")
        self.assertEqual(self.outcomes(), ["success", "attempted"])

    def test_denied_attempt_is_audited(self):
        with self.assertRaises(PermissionError):
            self.kaia.execute_tool(self.session, "example")

        self.assertEqual(self.outcomes(), ["denied", "attempted"])

    def test_revoked_permission_blocks_execution(self):
        self.give_permission()

        self.assertEqual(
            self.kaia.execute_tool(self.session, "example"),
            "TOOL EXECUTED THROUGH KAIA",
        )

        self.kaia.permissions.revoke_permission(
            self.staff_id,
            PERMISSION,
            self.grant("revoke_permission"),
        )

        with self.assertRaises(PermissionError):
            self.kaia.execute_tool(self.session, "example")

    # Identity and session lifecycle through the engine

    def test_a_bare_agent_id_is_refused_by_the_engine(self):
        self.give_permission()

        with self.assertRaises(SessionError):
            self.kaia.execute_tool(self.staff_id, "example")

    def test_closing_a_session_stops_it_working(self):
        self.give_permission()

        self.assertTrue(self.kaia.close_agent_session(self.session))

        with self.assertRaises(SessionError):
            self.kaia.execute_tool(self.session, "example")

    def test_pausing_an_agent_ends_its_sessions(self):
        self.give_permission()

        self.assertTrue(self.kaia.update_agent_status(self.staff_id, "paused"))

        self.assertEqual(self.kaia.sessions.active_sessions(), 0)

        with self.assertRaises(SessionError):
            self.kaia.execute_tool(self.session, "example")

    def test_reactivating_an_agent_does_not_revive_old_sessions(self):
        self.give_permission()

        self.kaia.update_agent_status(self.staff_id, "paused")
        self.kaia.update_agent_status(self.staff_id, "active")

        with self.assertRaises(SessionError):
            self.kaia.execute_tool(self.session, "example")

        fresh = self.kaia.open_agent_session(self.staff_id)

        self.assertEqual(
            self.kaia.execute_tool(fresh, "example"),
            "TOOL EXECUTED THROUGH KAIA",
        )

    def test_a_session_does_not_survive_a_restart(self):
        self.give_permission()

        with quiet():
            self.kaia.stop()
            self.kaia.start()

        with self.assertRaises(SessionError):
            self.kaia.execute_tool(self.session, "example")

    def test_sessions_need_a_running_engine(self):
        with quiet():
            self.kaia.stop()

        with self.assertRaises(RuntimeError):
            self.kaia.open_agent_session(self.staff_id)

    def test_cannot_open_a_session_for_an_unknown_agent(self):
        with self.assertRaises(ValueError):
            self.kaia.open_agent_session(9999)

    def test_status_reports_the_session_manager(self):
        self.assertTrue(self.kaia.get_status()["sessions_connected"])


if __name__ == "__main__":
    unittest.main()
