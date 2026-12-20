import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from agents.authentication import AuthenticationManager
from agents.authority_manager import AuthorityManager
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
            self.kaia.execute_tool(self.staff_id, "example")

    def test_authorised_execution_runs_and_is_audited(self):
        self.give_permission()

        result = self.kaia.execute_tool(self.staff_id, "example")

        self.assertEqual(result, "TOOL EXECUTED THROUGH KAIA")
        self.assertEqual(self.outcomes(), ["success", "attempted"])

    def test_denied_attempt_is_audited(self):
        with self.assertRaises(PermissionError):
            self.kaia.execute_tool(self.staff_id, "example")

        self.assertEqual(self.outcomes(), ["denied", "attempted"])

    def test_revoked_permission_blocks_execution(self):
        self.give_permission()

        self.assertEqual(
            self.kaia.execute_tool(self.staff_id, "example"),
            "TOOL EXECUTED THROUGH KAIA",
        )

        self.kaia.permissions.revoke_permission(
            self.staff_id,
            PERMISSION,
            self.grant("revoke_permission"),
        )

        with self.assertRaises(PermissionError):
            self.kaia.execute_tool(self.staff_id, "example")


if __name__ == "__main__":
    unittest.main()
