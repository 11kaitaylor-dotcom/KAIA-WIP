"""
KAIA Tool Executor

Controls, authorises and audits tool execution by agents.
"""


class ToolExecutor:
    """Executes tools after checking agent permissions."""

    def __init__(
        self,
        registry,
        agent_manager,
        permission_manager,
        audit_manager
    ):
        self.registry = registry
        self.agents = agent_manager
        self.permissions = permission_manager
        self.audit = audit_manager

    def execute(self, agent_id, tool_name, *args, **kwargs):
        """Execute and audit a tool request."""

        self.audit.record(
            agent_id,
            tool_name,
            "attempted",
            "Tool execution requested."
        )

        try:
            tool = self.registry.get_tool(tool_name)

            if tool is None:
                raise ValueError("Tool is not registered.")

            agent = self.agents.get_agent(agent_id)

            if agent is None:
                raise ValueError("Agent does not exist.")

            if agent["status"] != "active":
                raise PermissionError("Agent is not active.")

            required_permission = tool["required_permission"]

            if not self.permissions.check_permission(
                agent_id,
                required_permission
            ):
                raise PermissionError(
                    "Agent does not have permission to use this tool."
                )

        except PermissionError as error:
            self.audit.record(
                agent_id,
                tool_name,
                "denied",
                str(error)
            )
            raise

        except Exception as error:
            self.audit.record(
                agent_id,
                tool_name,
                "failed",
                str(error)
            )
            raise

        try:
            result = tool["function"](*args, **kwargs)

        except Exception as error:
            self.audit.record(
                agent_id,
                tool_name,
                "failed",
                str(error)
            )
            raise

        self.audit.record(
            agent_id,
            tool_name,
            "success",
            "Tool executed successfully."
        )

        return result
