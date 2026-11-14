
import tempfile
from pathlib import Path

from core.engine import KAIAEngine


def main():
    print("\n--- PERMISSION TESTS ---")

    with tempfile.TemporaryDirectory() as temp_dir:
        db_path = Path(temp_dir) / "kaia_test.db"

        kaia = KAIAEngine(
            agent_db_path=db_path,
            tool_audit_db_path=Path(temp_dir) / "audit.db",
        )

        try:
            kaia.start()

            agent_id = kaia.agents.register_agent(
                "Permission Test Staff",
                "Research",
                "Research Specialist",
            )

            print(
                "Agent permissions:",
                kaia.get_agent_permissions(agent_id),
            )

            print(
                "Research access:",
                kaia.check_agent_permission(
                    agent_id,
                    "research.web",
                ),
            )

            print(
                "Permission audit:",
                kaia.get_permission_audit(agent_id),
            )

        finally:
            if kaia.running:
                kaia.stop()

    print("\nTEST COMPLETE")


if __name__ == "__main__":
    main()
