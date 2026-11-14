
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from agents.manager import AgentManager
from agents.authentication import AuthenticationManager
from agents.authority_manager import AuthorityManager
from agents.permission_manager import PermissionManager

from tools.registry import ToolRegistry
from tools.executor import ToolExecutor
from tools.audit import ToolAuditManager


temp_dir = tempfile.TemporaryDirectory()
db_path = Path(temp_dir.name) / "kaia_test.db"
auth_db_path = Path(temp_dir.name) / "auth_test.db"

ceo_private_key = Ed25519PrivateKey.generate()
ceo_public_key = ceo_private_key.public_key()
grant_private_key = Ed25519PrivateKey.generate()

agents = AgentManager(db_path=db_path)
authentication = None
permissions = None
audit = ToolAuditManager(":memory:")

execution_count = 0


def example_tool():
    global execution_count
    execution_count += 1
    return "EXECUTED"


def create_grant(authority, agent_id, action, permission):
    scope = f"{permission}:agent_{agent_id}"

    challenge = authentication.create_challenge(
        "CEO",
        action,
        scope,
    )

    message = AuthenticationManager.encode_challenge(
        challenge["challenge_id"],
        challenge["principal"],
        challenge["action"],
        challenge["scope"],
        challenge["nonce"],
    )

    return authority.create_grant(
        challenge["challenge_id"],
        ceo_private_key.sign(message),
        action,
        agent_id,
        permission,
    )


try:
    agent_id = agents.register_agent(
        "Executor Test Staff",
        "Research",
        "Research Specialist",
    )

    authentication = AuthenticationManager(
        ceo_public_key,
        db_path=auth_db_path,
    )

    authority = AuthorityManager(
        authentication,
        grant_private_key,
    )

    permissions = PermissionManager(
        db_path=db_path,
        grant_public_key=authority.public_key,
    )

    registry = ToolRegistry()

    registry.register_tool(
        "example",
        example_tool,
        "research.web",
    )

    executor = ToolExecutor(
        registry,
        agents,
        permissions,
        audit,
    )

    print("\n--- TOOL EXECUTOR TESTS ---")

    # An agent without permission must be blocked.
    try:
        executor.execute(agent_id, "example")
        print("Unauthorised execution: FAILED")
    except PermissionError:
        print("Unauthorised execution: PASSED")

    print(
        "Function remained unexecuted:",
        execution_count == 0,
    )

    # Grant permission using signed CEO authority.
    grant = create_grant(
        authority,
        agent_id,
        "grant_permission",
        "research.web",
    )

    permissions.grant_permission(
        agent_id,
        "research.web",
        grant,
    )

    result = executor.execute(agent_id, "example")

    print("Authorised execution:", result)
    print("Execution count:", execution_count)

    # Revoke permission using a new signed grant.
    revoke_grant = create_grant(
        authority,
        agent_id,
        "revoke_permission",
        "research.web",
    )

    permissions.revoke_permission(
        agent_id,
        "research.web",
        revoke_grant,
    )

    try:
        executor.execute(agent_id, "example")
        print("Revoked permission: FAILED")
    except PermissionError:
        print("Revoked permission: PASSED")

    # Check the tool execution audit history.
    entries = audit.list_entries()

    print("Total audit entries:", len(entries))

    print(
        "Attempted executions:",
        sum(e["outcome"] == "attempted" for e in entries),
    )

    print(
        "Successful executions:",
        sum(e["outcome"] == "success" for e in entries),
    )

    print(
        "Denied executions:",
        sum(e["outcome"] == "denied" for e in entries),
    )

finally:
    audit.close()

    if permissions is not None:
        permissions.close()

    if authentication is not None:
        authentication.close()

    agents.close()
    temp_dir.cleanup()

print("\nTEST COMPLETE")
