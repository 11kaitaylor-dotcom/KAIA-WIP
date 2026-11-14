
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from agents.manager import AgentManager
from agents.authentication import AuthenticationManager
from agents.authority_manager import AuthorityManager
from agents.permission_manager import PermissionManager


temp_dir = tempfile.TemporaryDirectory()
db_path = Path(temp_dir.name) / "kaia_test.db"
auth_db_path = Path(temp_dir.name) / "auth_test.db"

ceo_private_key = Ed25519PrivateKey.generate()
ceo_public_key = ceo_private_key.public_key()
grant_private_key = Ed25519PrivateKey.generate()

agents = AgentManager(db_path=db_path)
authentication = None
permissions = None

print("\n--- KAIA AUTHORITY GRANT TESTS ---")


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
        "Test Research Staff",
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

    permission = "research.web"

    # Test 1: Grant a permission.
    grant = create_grant(
        authority,
        agent_id,
        "grant_permission",
        permission,
    )

    result = permissions.grant_permission(
        agent_id,
        permission,
        grant,
    )

    print("Permission granted:", result)
    print(
        "Permission active:",
        permissions.check_permission(agent_id, permission),
    )

    # Test 2: Reject replay.
    try:
        permissions.grant_permission(
            agent_id,
            permission,
            grant,
        )
        print("Grant replay rejection: FAILED")
    except Exception:
        print("Grant replay rejection: PASSED")

    # Test 3: Verify audit entry.
    audit = permissions.get_audit_log(agent_id)

    print(
        "Grant audit recorded:",
        len(audit) == 1 and audit[0]["action"] == "granted",
    )

    # Test 4: Revoke the permission.
    revoke_grant = create_grant(
        authority,
        agent_id,
        "revoke_permission",
        permission,
    )

    result = permissions.revoke_permission(
        agent_id,
        permission,
        revoke_grant,
    )

    print("Permission revoked:", result)
    print(
        "Permission inactive:",
        not permissions.check_permission(agent_id, permission),
    )

    # Test 5: Verify revoke audit entry.
    audit = permissions.get_audit_log(agent_id)

    print(
        "Revoke audit recorded:",
        len(audit) == 2 and audit[0]["action"] == "revoked",
    )

    # Test 6: Revoke grant replay.
    try:
        permissions.revoke_permission(
            agent_id,
            permission,
            revoke_grant,
        )
        print("Revoke replay rejection: FAILED")
    except Exception:
        print("Revoke replay rejection: PASSED")

    # Test 7: Failed action must not consume its grant.
    # The agent does not currently have this permission.
    rollback_grant = create_grant(
        authority,
        agent_id,
        "grant_permission",
        "files.read",
    )

    permissions.connection.execute(
        """
        CREATE TRIGGER reject_files_read
        BEFORE INSERT ON agent_permissions
        WHEN NEW.permission = 'files.read'
        BEGIN
            SELECT RAISE(ABORT, 'Simulated database failure');
        END;
        """
    )

    permissions.connection.commit()

    try:
        permissions.grant_permission(
            agent_id,
            "files.read",
            rollback_grant,
        )
        print("Transaction failure handling: FAILED")
    except Exception:
        print("Transaction failure handling: PASSED")

    usage = permissions.connection.execute(
        """
        SELECT grant_id
        FROM authority_grant_usage
        WHERE grant_id = ?
        """,
        (rollback_grant["payload"]["grant_id"],),
    ).fetchone()

    print(
        "Failed grant consumption rolled back:",
        usage is None,
    )

finally:
    if permissions is not None:
        permissions.close()

    if authentication is not None:
        authentication.close()

    agents.close()
    temp_dir.cleanup()

print("TEST COMPLETE")
