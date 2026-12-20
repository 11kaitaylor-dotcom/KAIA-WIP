import tempfile
import unittest
from pathlib import Path

from core.engine import KAIAEngine
from tests.helpers import isolated_engine_databases, quiet


class EnginePermissionTests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        temp_path = Path(temp.name)

        patch = isolated_engine_databases(temp_path)
        patch.__enter__()
        self.addCleanup(patch.__exit__, None, None, None)

        self.kaia = KAIAEngine(
            agent_db_path=temp_path / "agents.db",
            tool_audit_db_path=temp_path / "audit.db",
        )

        with quiet():
            self.kaia.start()

        self.addCleanup(self.stop_engine)

    def stop_engine(self):
        if self.kaia.running:
            with quiet():
                self.kaia.stop()

    def test_new_agent_has_no_permissions(self):
        agent_id = self.kaia.agents.register_agent(
            "Permission Test Staff",
            "Research",
            "Research Specialist",
        )

        self.assertEqual(self.kaia.get_agent_permissions(agent_id), [])

    def test_new_agent_cannot_use_research_access(self):
        agent_id = self.kaia.agents.register_agent(
            "Permission Test Staff",
            "Research",
            "Research Specialist",
        )

        self.assertFalse(
            self.kaia.check_agent_permission(agent_id, "research.web")
        )

    def test_new_agent_has_an_empty_permission_audit(self):
        agent_id = self.kaia.agents.register_agent(
            "Permission Test Staff",
            "Research",
            "Research Specialist",
        )

        self.assertEqual(self.kaia.get_permission_audit(agent_id), [])


if __name__ == "__main__":
    unittest.main()
