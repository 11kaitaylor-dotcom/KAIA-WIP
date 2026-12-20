import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from agents.authentication import AuthenticationManager
from agents.authority_manager import AuthorityManager
from agents.manager import AgentManager
from agents.permission_manager import PermissionManager
from agents.sessions import AgentSession, SessionError, SessionManager
from tests.helpers import FakeClock, issue_grant
from tools.audit import ToolAuditManager
from tools.executor import ToolExecutor
from tools.registry import ToolRegistry

PERMISSION = "research.web"


class ToolExecutorTests(unittest.TestCase):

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

        self.audit = ToolAuditManager(":memory:")
        self.addCleanup(self.audit.close)

        self.clock = FakeClock()
        self.sessions = SessionManager(
            self.agents,
            ttl=60,
            clock=self.clock,
        )

        self.calls = 0

        def example_tool():
            self.calls += 1
            return "EXECUTED"

        self.registry = ToolRegistry()
        self.registry.register_tool("example", example_tool, PERMISSION)

        self.executor = ToolExecutor(
            self.registry,
            self.agents,
            self.permissions,
            self.audit,
            self.sessions,
        )

        self.agent_id = self.agents.register_agent(
            "Executor Test Staff",
            "Research",
            "Research Specialist",
        )
        self.session = self.sessions.open(self.agent_id)

    def grant(self, action, agent_id=None):
        return issue_grant(
            self.authentication,
            self.authority,
            self.ceo_key,
            agent_id or self.agent_id,
            action,
            PERMISSION,
        )

    def give_permission(self, agent_id=None):
        self.permissions.grant_permission(
            agent_id or self.agent_id,
            PERMISSION,
            self.grant("grant_permission", agent_id),
        )

    def take_permission_away(self):
        self.permissions.revoke_permission(
            self.agent_id,
            PERMISSION,
            self.grant("revoke_permission"),
        )

    def count(self, outcome):
        return sum(
            entry["outcome"] == outcome
            for entry in self.audit.list_entries()
        )

    def second_agent(self):
        agent_id = self.agents.register_agent(
            "Second Staff",
            "Research",
            "Research Specialist",
        )

        return agent_id, self.sessions.open(agent_id)

    # Permissions, as before

    def test_agent_without_permission_is_blocked(self):
        with self.assertRaises(PermissionError):
            self.executor.execute(self.session, "example")

        self.assertEqual(self.calls, 0)

    def test_agent_with_permission_runs_the_tool(self):
        self.give_permission()

        result = self.executor.execute(self.session, "example")

        self.assertEqual(result, "EXECUTED")
        self.assertEqual(self.calls, 1)

    def test_revoked_permission_blocks_the_tool_again(self):
        self.give_permission()
        self.executor.execute(self.session, "example")
        self.take_permission_away()

        with self.assertRaises(PermissionError):
            self.executor.execute(self.session, "example")

        self.assertEqual(self.calls, 1)

    def test_unknown_tool_is_refused_and_audited(self):
        with self.assertRaises(ValueError):
            self.executor.execute(self.session, "no_such_tool")

        self.assertEqual(self.count("failed"), 1)

    def test_audit_history_covers_the_whole_sequence(self):
        with self.assertRaises(PermissionError):
            self.executor.execute(self.session, "example")

        self.give_permission()
        self.executor.execute(self.session, "example")
        self.take_permission_away()

        with self.assertRaises(PermissionError):
            self.executor.execute(self.session, "example")

        self.assertEqual(len(self.audit.list_entries()), 6)
        self.assertEqual(self.count("attempted"), 3)
        self.assertEqual(self.count("success"), 1)
        self.assertEqual(self.count("denied"), 2)

    def test_audit_entries_carry_the_session_owner(self):
        self.give_permission()
        self.executor.execute(self.session, "example")

        for entry in self.audit.list_entries():
            self.assertEqual(entry["agent_id"], self.agent_id)

    # Identity: the caller cannot choose who the tool runs as

    def test_a_bare_agent_id_is_refused_even_when_it_has_permission(self):
        self.give_permission()

        with self.assertRaises(SessionError):
            self.executor.execute(self.agent_id, "example")

        self.assertEqual(self.calls, 0)

    def test_refused_identity_is_audited_without_an_agent(self):
        self.give_permission()

        with self.assertRaises(SessionError):
            self.executor.execute(self.agent_id, "example")

        entries = self.audit.list_entries()

        self.assertEqual(
            [entry["outcome"] for entry in entries],
            ["denied", "attempted"],
        )
        self.assertTrue(all(entry["agent_id"] is None for entry in entries))

    def test_a_forged_session_is_refused(self):
        self.give_permission()

        forged = AgentSession(self.agent_id, "not-a-real-token")

        with self.assertRaises(SessionError):
            self.executor.execute(forged, "example")

        self.assertEqual(self.calls, 0)

    def test_one_agent_cannot_use_anothers_permission(self):
        other_id, other_session = self.second_agent()
        self.give_permission()

        with self.assertRaises(PermissionError):
            self.executor.execute(other_session, "example")

        self.assertEqual(self.calls, 0)

        denied = [
            entry
            for entry in self.audit.list_entries()
            if entry["outcome"] == "denied"
        ]
        self.assertEqual(denied[0]["agent_id"], other_id)

    def test_changing_the_agent_id_on_a_session_changes_nothing(self):
        other_id, _ = self.second_agent()
        self.give_permission()

        tampered = AgentSession(other_id, self.session.token)

        self.assertEqual(self.executor.execute(tampered, "example"), "EXECUTED")

        for entry in self.audit.list_entries():
            self.assertEqual(entry["agent_id"], self.agent_id)

    def test_a_tampered_session_cannot_borrow_another_agents_identity(self):
        other_id, other_session = self.second_agent()
        self.give_permission()

        # Holds the other agent's token but claims to be the permitted agent.
        tampered = AgentSession(self.agent_id, other_session.token)

        with self.assertRaises(PermissionError):
            self.executor.execute(tampered, "example")

        self.assertEqual(self.calls, 0)

    # Session lifecycle

    def test_an_ended_session_is_refused(self):
        self.give_permission()
        self.sessions.end(self.session)

        with self.assertRaises(SessionError):
            self.executor.execute(self.session, "example")

        self.assertEqual(self.calls, 0)

    def test_an_expired_session_is_refused(self):
        self.give_permission()
        self.clock.advance(60)

        with self.assertRaises(SessionError):
            self.executor.execute(self.session, "example")

        self.assertEqual(self.calls, 0)

    def test_a_paused_agent_is_refused_even_with_a_live_session(self):
        self.give_permission()
        self.agents.update_status(self.agent_id, "paused")

        with self.assertRaises(PermissionError):
            self.executor.execute(self.session, "example")

        self.assertEqual(self.calls, 0)


if __name__ == "__main__":
    unittest.main()
