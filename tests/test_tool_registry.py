import unittest

from tools.registry import ToolRegistry


def example_tool():
    return "Tool executed successfully."


class ToolRegistryTests(unittest.TestCase):

    def setUp(self):
        self.registry = ToolRegistry()

    def register_example(self):
        return self.registry.register_tool(
            "example",
            example_tool,
            "tools.execute",
            "Example test tool",
        )

    def test_registration_succeeds(self):
        self.assertTrue(self.register_example())

    def test_tool_details_are_stored(self):
        self.register_example()

        tool = self.registry.get_tool("example")

        self.assertIs(tool["function"], example_tool)
        self.assertEqual(tool["required_permission"], "tools.execute")
        self.assertEqual(tool["description"], "Example test tool")

    def test_listing_hides_the_function(self):
        self.register_example()

        self.assertEqual(
            self.registry.list_tools(),
            [
                {
                    "name": "example",
                    "required_permission": "tools.execute",
                    "description": "Example test tool",
                }
            ],
        )

    def test_duplicate_names_are_rejected(self):
        self.register_example()

        with self.assertRaises(ValueError):
            self.registry.register_tool(
                "example",
                example_tool,
                "tools.execute",
            )

    def test_non_callable_tool_is_rejected(self):
        with self.assertRaises(ValueError):
            self.registry.register_tool(
                "broken",
                "not a function",
                "tools.execute",
            )

    def test_unknown_tool_is_none(self):
        self.assertIsNone(self.registry.get_tool("missing"))

    def test_removal_empties_the_registry(self):
        self.register_example()

        self.assertTrue(self.registry.unregister_tool("example"))
        self.assertEqual(self.registry.list_tools(), [])
        self.assertFalse(self.registry.unregister_tool("example"))


if __name__ == "__main__":
    unittest.main()
