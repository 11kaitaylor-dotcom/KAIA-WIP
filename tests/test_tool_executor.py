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
from tests.helpers import issue_grant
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
        )

        self.agent_id = self.agents.register_agent(
            "Executor Test Staff",
            "Research",
            "Research Specialist",
        )

    def grant(self, action):
        return issue_grant(
            self.authentication,
            self.authority,
            self.ceo_key,
            self.agent_id,
            action,
            PERMISSION,
        )

    def give_permission(self):
        self.permissions.grant_permission(
            self.agent_id,
            PERMISSION,
            self.grant("grant_permission"),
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

    def test_agent_without_permission_is_blocked(self):
        with self.assertRaises(PermissionError):
            self.executor.execute(self.agent_id, "example")

        self.assertEqual(self.calls, 0)

    def test_agent_with_permission_runs_the_tool(self):
        self.give_permission()

        result = self.executor.execute(self.agent_id, "example")

        self.assertEqual(result, "EXECUTED")
        self.assertEqual(self.calls, 1)

    def test_revoked_permission_blocks_the_tool_again(self):
        self.give_permission()
        self.executor.execute(self.agent_id, "example")
        self.take_permission_away()

        with self.assertRaises(PermissionError):
            self.executor.execute(self.agent_id, "example")

        self.assertEqual(self.calls, 1)

    def test_unknown_tool_is_refused_and_audited(self):
        with self.assertRaises(ValueError):
            self.executor.execute(self.agent_id, "no_such_tool")

        self.assertEqual(self.count("failed"), 1)

    def test_audit_history_covers_the_whole_sequence(self):
        with self.assertRaises(PermissionError):
            self.executor.execute(self.agent_id, "example")

        self.give_permission()
        self.executor.execute(self.agent_id, "example")
        self.take_permission_away()

        with self.assertRaises(PermissionError):
            self.executor.execute(self.agent_id, "example")

        self.assertEqual(len(self.audit.list_entries()), 6)
        self.assertEqual(self.count("attempted"), 3)
        self.assertEqual(self.count("success"), 1)
        self.assertEqual(self.count("denied"), 2)


if __name__ == "__main__":
    unittest.main()
