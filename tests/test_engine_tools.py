
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from core.engine import KAIAEngine
from agents.authentication import AuthenticationManager
from agents.authority_manager import AuthorityManager


def example_tool():
    return "TOOL EXECUTED THROUGH KAIA"


def main():
    print("\n--- KAIA ENGINE TOOL TESTS ---")

    with tempfile.TemporaryDirectory() as temp_dir:
        temp_path = Path(temp_dir)

        agent_db = temp_path / "agents.db"
        audit_db = temp_path / "tool_audit.db"
        auth_db = temp_path / "authentication.db"

        ceo_private_key = Ed25519PrivateKey.generate()
        grant_private_key = Ed25519PrivateKey.generate()

        authentication = AuthenticationManager(
            ceo_private_key.public_key(),
            db_path=auth_db,
        )

        authority = AuthorityManager(
            authentication,
            grant_private_key,
        )

        kaia = KAIAEngine(
            agent_db_path=agent_db,
            grant_public_key=authority.public_key,
            tool_audit_db_path=audit_db,
        )

        try:
            kaia.start()

            staff_id = kaia.agents.register_agent(
                "Engine Integration Test Staff",
                "Research",
                "Research Specialist",
            )

            kaia.tool_registry.register_tool(
                "example",
                example_tool,
                "research.web",
                "Test tool",
            )

            print("Registered tools:", kaia.list_tools())

            try:
                kaia.execute_tool(staff_id, "example")
                print("Unauthorised execution: FAILED")
            except PermissionError:
                print("Unauthorised execution: PASSED")

            def create_grant(action):
                permission = "research.web"
                scope = f"{permission}:agent_{staff_id}"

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
                    staff_id,
                    permission,
                )

            grant = create_grant("grant_permission")

            kaia.permissions.grant_permission(
                staff_id,
                "research.web",
                grant,
            )

            result = kaia.execute_tool(staff_id, "example")
            print("Authorised execution:", result)

            entries = kaia.tool_audit.list_entries()

            print("Audit entries:", len(entries))
            print(
                "Successful execution recorded:",
                any(entry["outcome"] == "success" for entry in entries),
            )

            revoke_grant = create_grant("revoke_permission")

            kaia.permissions.revoke_permission(
                staff_id,
                "research.web",
                revoke_grant,
            )

            try:
                kaia.execute_tool(staff_id, "example")
                print("Revoked permission: FAILED")
            except PermissionError:
                print("Revoked permission: PASSED")

        finally:
            if kaia.running:
                kaia.stop()

            authentication.close()

    print("\nTEST COMPLETE")


if __name__ == "__main__":
    main()
