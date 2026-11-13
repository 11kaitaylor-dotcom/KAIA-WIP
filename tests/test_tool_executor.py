from agents.manager import AgentManager
from agents.permission_manager import PermissionManager
from tools.registry import ToolRegistry
from tools.executor import ToolExecutor


agents = AgentManager()
permissions = PermissionManager()

registry = ToolRegistry()

execution_count = 0


def example_tool():
    global execution_count
    execution_count += 1
    return "EXECUTED"


try:
    agent = agents.get_agent(1)

    registry.register_tool(
        "example",
        example_tool,
        "research.web"
    )

    executor = ToolExecutor(
        registry,
        agents,
        permissions
    )

    print("\n--- TOOL EXECUTOR TESTS ---")

    # An agent without permission must be blocked.
    try:
        executor.execute(1, "example")
        print("Unauthorised execution: FAILED")
    except PermissionError:
        print("Unauthorised execution: PASSED")

    print(
        "Function remained unexecuted:",
        execution_count == 0
    )

    # Grant permission and test successful execution.
    permissions.grant_permission(
        1,
        "research.web",
        "CEO"
    )

    result = executor.execute(1, "example")

    print("Authorised execution:", result)
    print("Execution count:", execution_count)

    # Revoke permission and confirm access is blocked again.
    permissions.revoke_permission(
        1,
        "research.web",
        "CEO"
    )

    try:
        executor.execute(1, "example")
        print("Revoked permission: FAILED")
    except PermissionError:
        print("Revoked permission: PASSED")

finally:
    permissions.close()
    agents.close()

print("\nTEST COMPLETE")
