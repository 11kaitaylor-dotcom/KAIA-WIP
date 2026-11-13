from core.engine import KAIAEngine


kaia = KAIAEngine()

try:
    kaia.start()

    print("\n--- PERMISSION TESTS ---")

    print(
        "Agent permissions:",
        kaia.get_agent_permissions(1)
    )

    print(
        "Research access:",
        kaia.check_agent_permission(
            1,
            "research.web"
        )
    )

    print(
        "Permission audit:",
        kaia.get_permission_audit(1)
    )

finally:
    if kaia.running:
        kaia.stop()
