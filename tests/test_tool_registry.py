from tools.registry import ToolRegistry


def example_tool():
    return "Tool executed successfully."


registry = ToolRegistry()

print("\n--- TOOL REGISTRY TESTS ---")

print(
    "Registration:",
    registry.register_tool(
        "example",
        example_tool,
        "tools.execute",
        "Example test tool"
    )
)

print("Tool details:", registry.get_tool("example"))

print("Available tools:", registry.list_tools())

print(
    "Duplicate protection:",
    end=" "
)

try:
    registry.register_tool(
        "example",
        example_tool,
        "tools.execute"
    )
except ValueError:
    print("PASSED")

print(
    "Removal:",
    registry.unregister_tool("example")
)

print(
    "Registry empty:",
    len(registry.list_tools()) == 0
)

print("\nTEST COMPLETE")
