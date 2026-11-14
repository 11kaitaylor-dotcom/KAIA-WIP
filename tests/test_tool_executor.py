from agents.manager import AgentManager
from agents.permission_manager import PermissionManager
from tools.registry import ToolRegistry
from tools.executor import ToolExecutor
from tools.audit import ToolAuditManager
from agents.authority import create_ceo_authority


agents = AgentManager()
permissions = PermissionManager()
audit = ToolAuditManager(":memory:")

registry = ToolRegistry()

execution_count = 0


def example_tool():
    global execution_count
    execution_count += 1
    return "EXECUTED"


try:
    registry.register_tool(
        "example",
        example_tool,
        "research.web"
    )

    executor = ToolExecutor(
        registry,
        agents,
        permissions,
        audit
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
        create_ceo_authority()
    )

    result = executor.execute(1, "example")

    print("Authorised execution:", result)
    print("Execution count:", execution_count)

    # Revoke permission and confirm access is blocked again.
    permissions.revoke_permission(
        1,
        "research.web",
        create_ceo_authority()
    )

    try:
        executor.execute(1, "example")
        print("Revoked permission: FAILED")
    except PermissionError:
        print("Revoked permission: PASSED")

    # Check the audit history.
    entries = audit.list_entries()

    print("Total audit entries:", len(entries))
    print(
        "Attempted executions:",
        sum(e["outcome"] == "attempted" for e in entries)
    )
    print(
        "Successful executions:",
        sum(e["outcome"] == "success" for e in entries)
    )
    print(
        "Denied executions:",
        sum(e["outcome"] == "denied" for e in entries)
    )

finally:
    audit.close()
    permissions.close()
    agents.close()

print("\nTEST COMPLETE")
