
"""
KAIA Agent Permissions

Defines the permission catalogue and delegated authority policy.
"""

# All recognised permissions within KAIA.

PERMISSION_CATALOG = {
    "memory.read",
    "memory.write",

    "tasks.read",
    "tasks.create",
    "tasks.update",
    "tasks.assign",

    "agents.read",
    "agents.register",
    "agents.update",

    "agents.permissions.manage",

    "reports.read",
    "reports.submit",

    "research.web",

    "files.read",
    "files.write",

    "tools.execute",

    "finance.read",
    "finance.transact",

    "system.install",
    "system.execute_shell",
    "system.delete",

    "external.communicate",
}


# Permissions KAIA may delegate to specialist agents.

KAIA_DELEGABLE_PERMISSIONS = {
    "memory.read",

    "tasks.read",
    "tasks.create",
    "tasks.update",

    "agents.read",

    "reports.read",
    "reports.submit",

    "research.web",

    "files.read",
}


# Permissions reserved for KAIA's own management authority.
# These cannot be delegated to specialist agents.

KAIA_MANAGEMENT_PERMISSIONS = {
    "agents.permissions.manage",
}


# Permissions requiring CEO authorisation.

CEO_ONLY_PERMISSIONS = (
    PERMISSION_CATALOG
    - KAIA_DELEGABLE_PERMISSIONS
    - KAIA_MANAGEMENT_PERMISSIONS
)
