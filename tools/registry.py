"""
KAIA Tool Registry

Central registry for tools available to KAIA and her agents.
"""

class ToolRegistry:
    """Registers and retrieves available tools."""

    def __init__(self):
        self.tools = {}

    def register_tool(
        self,
        name,
        function,
        required_permission,
        description=""
    ):
        """Register a tool and its permission requirement."""

        if not name or not isinstance(name, str):
            raise ValueError("Tool name must be a valid string.")

        if not callable(function):
            raise ValueError("Tool must have an executable function.")

        if name in self.tools:
            raise ValueError("Tool is already registered.")

        self.tools[name] = {
            "function": function,
            "required_permission": required_permission,
            "description": description
        }

        return True

    def get_tool(self, name):
        """Retrieve a registered tool."""

        return self.tools.get(name)

    def list_tools(self):
        """List registered tools without exposing their functions."""

        return [
            {
                "name": name,
                "required_permission": details["required_permission"],
                "description": details["description"]
            }
            for name, details in self.tools.items()
        ]

    def unregister_tool(self, name):
        """Remove a registered tool."""

        if name not in self.tools:
            return False

        del self.tools[name]
        return True
