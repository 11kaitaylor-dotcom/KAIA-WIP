"""
KAIA Tool Executor

Controls and authorises tool execution by agents.
"""


class ToolExecutor:
    """Executes tools after checking agent permissions."""

    def __init__(
        self,
        registry,
        agent_manager,
        permission_manager
    ):
        self.registry = registry
        self.agents = agent_manager
        self.permissions = permission_manager

    def execute(self, agent_id, tool_name, *args, **kwargs):
        """Execute a tool if the agent is authorised."""

        # Confirm the tool exists.
        tool = self.registry.get_tool(tool_name)

        if tool is None:
            raise ValueError("Tool is not registered.")

        # Confirm the agent exists.
        agent = self.agents.get_agent(agent_id)

        if agent is None:
            raise ValueError("Agent does not exist.")

        # Confirm the agent is active.
        if agent["status"] != "active":
            raise PermissionError("Agent is not active.")

        # Check the required permission.
        required_permission = tool["required_permission"]

        if not self.permissions.check_permission(
            agent_id,
            required_permission
        ):
            raise PermissionError(
                "Agent does not have permission to use this tool."
            )

        # Execute only after all checks pass.
        return tool["function"](*args, **kwargs)
