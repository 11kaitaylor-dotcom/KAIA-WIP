from tools.audit import ToolAuditManager


audit = ToolAuditManager(":memory:")

try:
    print("\n--- TOOL AUDIT TESTS ---")

    first = audit.record(
        1,
        "web_search",
        "success",
        "Search completed"
    )

    second = audit.record(
        1,
        "file_read",
        "denied",
        "Missing permission"
    )

    audit.record(
        2,
        "code_execute",
        "failed",
        "Execution error"
    )

    print("First entry ID:", first)
    print("Second entry ID:", second)

    entries = audit.list_entries()

    print("Total entries:", len(entries))

    print(
        "Agent 1 entries:",
        len(audit.list_entries(agent_id=1))
    )

    print(
        "Latest outcome:",
        entries[0]["outcome"]
    )

    print(
        "Denied action recorded:",
        any(
            entry["outcome"] == "denied"
            for entry in entries
        )
    )

    print(
        "Failed action recorded:",
        any(
            entry["outcome"] == "failed"
            for entry in entries
        )
    )

finally:
    audit.close()

print("\nTEST COMPLETE")
