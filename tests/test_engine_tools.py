from core.engine import KAIAEngine
from agents.authority import create_ceo_authority


def example_tool():
    return "TOOL EXECUTED THROUGH KAIA"


kaia = KAIAEngine()

try:
    print("\n--- KAIA ENGINE TOOL TESTS ---")

    kaia.start()

    kaia.tool_registry.register_tool(
        "example",
        example_tool,
        "research.web",
        "Test tool"
    )

    print("Registered tools:", kaia.list_tools())

    # Confirm unauthorised execution is blocked.
    try:
        kaia.execute_tool(1, "example")
        print("Unauthorised execution: FAILED")
    except PermissionError:
        print("Unauthorised execution: PASSED")

    # Grant permission and execute through the engine.
    kaia.permissions.grant_permission(
        1,
        "research.web",
        create_ceo_authority()
    )

    result = kaia.execute_tool(1, "example")

    print("Authorised execution:", result)

    # Check the audit history.
    entries = kaia.tool_audit.list_entries()

    print("Audit entries:", len(entries))
    print(
        "Successful execution recorded:",
        any(e["outcome"] == "success" for e in entries)
    )

    # Revoke permission again.
    kaia.permissions.revoke_permission(
        1,
        "research.web",
        create_ceo_authority()
    )

finally:
    kaia.stop()

print("\nTEST COMPLETE")
