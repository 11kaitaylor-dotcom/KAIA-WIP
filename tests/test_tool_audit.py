import unittest

from tools.audit import ToolAuditManager


class ToolAuditTests(unittest.TestCase):

    def setUp(self):
        self.audit = ToolAuditManager(":memory:")
        self.addCleanup(self.audit.close)

    def record_sample_entries(self):
        first = self.audit.record(
            1,
            "web_search",
            "success",
            "Search completed",
        )
        second = self.audit.record(
            1,
            "file_read",
            "denied",
            "Missing permission",
        )
        third = self.audit.record(
            2,
            "code_execute",
            "failed",
            "Execution error",
        )

        return first, second, third

    def test_entries_get_increasing_ids(self):
        first, second, third = self.record_sample_entries()

        self.assertEqual((first, second, third), (1, 2, 3))

    def test_all_entries_are_listed_newest_first(self):
        self.record_sample_entries()

        entries = self.audit.list_entries()

        self.assertEqual(len(entries), 3)
        self.assertEqual(entries[0]["outcome"], "failed")
        self.assertEqual(entries[0]["tool_name"], "code_execute")
        self.assertEqual(entries[-1]["outcome"], "success")

    def test_entries_can_be_filtered_by_agent(self):
        self.record_sample_entries()

        entries = self.audit.list_entries(agent_id=1)

        self.assertEqual(len(entries), 2)
        self.assertTrue(all(entry["agent_id"] == 1 for entry in entries))

    def test_denied_and_failed_actions_are_recorded(self):
        self.record_sample_entries()

        outcomes = {
            entry["outcome"] for entry in self.audit.list_entries()
        }

        self.assertIn("denied", outcomes)
        self.assertIn("failed", outcomes)


if __name__ == "__main__":
    unittest.main()
