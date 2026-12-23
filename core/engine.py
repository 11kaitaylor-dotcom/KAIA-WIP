"""
KAIA Core - Application Engine

Initialises and coordinates KAIA's core components.
"""

import time

from core.identity import get_identity
from core.trust import load_trusted_grant_key
from memory.store import MemoryStore
from core.tasks import TaskManager
from agents.manager import AgentManager
from core.reports import ReportManager
from agents.permission_manager import PermissionManager
from agents.sessions import SessionManager
from tools.registry import ToolRegistry
from tools.executor import ToolExecutor
from tools.audit import ToolAuditManager

class KAIAEngine:
    """Central application controller for KAIA."""

    def __init__(
        self,
        agent_db_path=None,
        grant_public_key=None,
        tool_audit_db_path=None,
        session_ttl=SessionManager.DEFAULT_TTL,
        clock=time.time
    ):
        self.identity = get_identity()
        self.running = False

        self.agent_db_path = agent_db_path
        self.grant_public_key = grant_public_key
        self.tool_audit_db_path = tool_audit_db_path
        self.session_ttl = session_ttl
        self.clock = clock

        self.memory = None
        self.tasks = None
        self.agents = None
        self.reports = None
        self.permissions = None
        self.tool_registry = None
        self.tool_audit = None
        self.tool_executor = None
        self.sessions = None

    def start(self):
        """Initialise KAIA and connect its systems."""

        if self.running:
            print("KAIA is already running.")
            return

        print("\nInitialising KAIA...")

        try:
            self.memory = MemoryStore()
            self.tasks = TaskManager()
            self.reports = ReportManager()
            self.agents = AgentManager(
                db_path=self.agent_db_path
            )
            self.permissions = PermissionManager(
                db_path=self.agent_db_path,
                grant_public_key=self.grant_public_key,
                clock=self.clock
            )
            self.tool_registry = ToolRegistry()
            self.tool_audit = ToolAuditManager(
                db_path=self.tool_audit_db_path
            )
            self.sessions = SessionManager(
                self.agents,
                ttl=self.session_ttl
            )
            self.tool_executor = ToolExecutor(
                self.tool_registry,
                self.agents,
                self.permissions,
                self.tool_audit,
                self.sessions
            )

        except Exception:
            self._close_connections()
            raise

        self.running = True

        print(f"Welcome back. I am {self.identity['name']}.")
        print(f"Version: {self.identity['version']}")
        print(f"Operating role: {self.identity['role']}")
        print("Memory: CONNECTED")
        print("Task management: CONNECTED")
        print("Agent management: CONNECTED")
        print("Reports: CONNECTED")
        print("Core engine initialised successfully.")
        print("Status: ONLINE\n")

    def _check_running(self):
        """Ensure KAIA is running before accessing systems."""

        if not self.running:
            raise RuntimeError("KAIA is not running.")

    def _close_connections(self):
        """Close all available database connections."""

        for component in (
            self.sessions,
            self.tool_audit,
            self.reports,
            self.permissions,
            self.agents,
            self.tasks,
            self.memory
        ):
            if component is not None:
                component.close()

        self.sessions = None
        self.reports = None
        self.permissions = None
        self.tool_registry = None
        self.tool_audit = None
        self.tool_executor = None
        self.agents = None
        self.tasks = None
        self.memory = None

    def get_status(self):
        """Return the current application status."""

        return {
            "name": self.identity["name"],
            "version": self.identity["version"],
            "running": self.running,
            "memory_connected": self.memory is not None,
            "tasks_connected": self.tasks is not None,
            "agents_connected": self.agents is not None,
            "reports_connected": self.reports is not None,
            "permissions_connected": self.permissions is not None,
            "tool_registry_connected": self.tool_registry is not None,
            "tool_audit_connected": self.tool_audit is not None,
            "tool_executor_connected": self.tool_executor is not None,
            "sessions_connected": self.sessions is not None,
            "status": "ONLINE" if self.running else "OFFLINE",
        }

    # MEMORY OPERATIONS

    def remember(self, category, content):
        self._check_running()
        return self.memory.remember(category, content)

    def recall(self, search=None, category=None, limit=20):
        self._check_running()
        return self.memory.recall(search, category, limit)

    # TASK OPERATIONS

    def create_task(
        self,
        title,
        description="",
        priority="normal",
        assigned_to="KAIA",
        deadline=None
    ):
        self._check_running()

        return self.tasks.create_task(
            title,
            description,
            priority,
            assigned_to,
            deadline
        )

    def get_task(self, task_id):
        self._check_running()
        return self.tasks.get_task(task_id)

    def list_tasks(self, status=None):
        self._check_running()
        return self.tasks.list_tasks(status)

    def update_task_status(self, task_id, status):
        self._check_running()
        return self.tasks.update_status(task_id, status)

    def assign_task(self, task_id, agent_id):
        """Assign a task to an active specialist agent."""

        self._check_running()

        agent = self.agents.get_agent(agent_id)

        if agent is None:
            raise ValueError("Agent does not exist.")

        if agent["status"] != "active":
            raise ValueError("Agent is not active.")

        success = self.tasks.assign_task(
            task_id,
            agent["name"]
        )

        return success

    # REPORT OPERATIONS


    def submit_agent_report(
        self,
        task_id,
        agent_id,
        outcome,
        content
    ):
        """Submit a report and update the task lifecycle."""

        self._check_running()

        agent = self.agents.get_agent(agent_id)

        if agent is None:
            raise ValueError("Agent does not exist.")

        if agent["status"] != "active":
            raise ValueError("Agent is not active.")

        task = self.tasks.get_task(task_id)

        if task is None:
            raise ValueError("Task does not exist.")

        if task["assigned_to"] != agent["name"]:
            raise ValueError("Task is not assigned to this agent.")

        if task["status"] in ("completed", "cancelled"):
            raise ValueError("Task is already closed.")

        if not isinstance(outcome, str):
            raise ValueError("Invalid report outcome.")

        outcome = outcome.lower().strip()

        status_mapping = {
            "progress": "in_progress",
            "completed": "completed",
            "blocked": "blocked",
            "failed": "failed"
        }

        if outcome not in status_mapping:
            raise ValueError("Invalid report outcome.")

        report_id = self.reports.submit_report(
            task_id,
            agent_id,
            agent["name"],
            outcome,
            content
        )

        self.tasks.update_status(
            task_id,
            status_mapping[outcome]
        )

        return report_id

    def get_agent_reports(
        self,
        task_id=None,
        agent_id=None
    ):
        """Retrieve agent work reports."""

        self._check_running()

        return self.reports.list_reports(
            task_id,
            agent_id
        )
    # AGENT OPERATIONS

    def register_agent(
        self,
        name,
        department,
        role,
        description="",
        capabilities=None
    ):
        self._check_running()

        return self.agents.register_agent(
            name,
            department,
            role,
            description,
            capabilities
        )

    def get_agent(self, agent_id):
        self._check_running()
        return self.agents.get_agent(agent_id)

    def list_agents(self, department=None, status=None):
        self._check_running()

        return self.agents.list_agents(
            department,
            status
        )

    def update_agent_status(self, agent_id, status):
        self._check_running()

        updated = self.agents.update_status(
            agent_id,
            status
        )

        # A paused or retired agent must not keep acting on an old session.
        if updated and status != "active":
            self.sessions.end_agent(agent_id)

        return updated

    # PERMISSION OPERATIONS

    def check_agent_permission(self, agent_id, permission):
        """Check whether an agent has a specific permission."""

        self._check_running()

        return self.permissions.check_permission(
            agent_id,
            permission
        )

    def get_agent_permissions(self, agent_id):
        """Retrieve an agent's granted permissions."""

        self._check_running()

        return self.permissions.list_permissions(
            agent_id
        )

    def get_permission_audit(self, agent_id=None):
        """Retrieve permission change history."""

        self._check_running()

        return self.permissions.get_audit_log(
            agent_id
        )

    # DELEGATION OPERATIONS

    def delegate_permission_to_kaia(self, permission, grant):
        """
        Record a signed CEO delegation: KAIA may grant this one permission
        to staff until the delegation expires. Returns the delegation ID.
        """

        self._check_running()

        return self.permissions.delegate_permission(
            permission,
            grant
        )

    def revoke_kaia_delegation(self, permission, grant):
        """
        Take a delegation back with a signed CEO grant. Every staff
        permission KAIA granted under it is withdrawn at once.
        """

        self._check_running()

        return self.permissions.revoke_delegation(
            permission,
            grant
        )

    def kaia_grant_permission(self, agent_id, permission):
        """
        Grant a permission to staff as KAIA, within a CEO delegation.

        This is a trust boundary: call it only from KAIA's own host code.
        The CEO's delegation limits what it can do, but nothing here checks
        who is calling.
        """

        self._check_running()

        return self.permissions.kaia_grant_permission(
            agent_id,
            permission
        )

    def kaia_revoke_permission(self, agent_id, permission):
        """
        Revoke a permission KAIA granted, as KAIA. Same trust boundary as
        kaia_grant_permission.
        """

        self._check_running()

        return self.permissions.kaia_revoke_permission(
            agent_id,
            permission
        )

    def list_delegations(self, active_only=True):
        """List the authority the CEO has delegated to KAIA."""

        self._check_running()

        return self.permissions.list_delegations(
            active_only
        )

    def get_delegation_audit(self):
        """Retrieve delegation history, including refused attempts."""

        self._check_running()

        return self.permissions.get_delegation_audit()

    # TOOL OPERATIONS

    def list_tools(self):
        """List tools available to KAIA."""
        self._check_running()
        return self.tool_registry.list_tools()

    # AGENT SESSIONS

    def open_agent_session(self, agent_id):
        """
        Open the session an agent's tool calls will run under.

        This is a trust boundary. Call it only from KAIA's own host code,
        never from anything driven by model output or tool results: whoever
        holds a session acts as that agent.
        """
        self._check_running()
        return self.sessions.open(agent_id)

    def close_agent_session(self, session):
        """End one agent session. Returns True if it was live."""
        self._check_running()
        return self.sessions.end(session)

    def execute_tool(self, session, tool_name, *args, **kwargs):
        """
        Execute a tool through permission checks and auditing.

        The agent is identified by its session, never by a caller-supplied ID.
        """
        self._check_running()
        return self.tool_executor.execute(
            session,
            tool_name,
            *args,
            **kwargs
        )

    def stop(self):
        """Safely shut down KAIA."""

        if not self.running:
            print("KAIA is already offline.")
            return

        self._close_connections()
        self.running = False

        print("KAIA has shut down safely.")


def build_engine(home=None):
    """
    Create the engine, trusting the grant key in KAIA's home folder.

    The engine only ever loads a public key. The CEO's private keys are
    opened by the CEO console (python3 -m ceo), never here. With no key set
    up yet the engine still runs, but it cannot accept any grant.
    """

    return KAIAEngine(
        grant_public_key=load_trusted_grant_key(home)
    )


def main():
    """Application entry point."""

    kaia = build_engine()

    if kaia.grant_public_key is None:
        print("Authority: no grant key found. Run: python3 -m ceo init")

    try:
        kaia.start()
        print("System status:", kaia.get_status())

    finally:
        if kaia.running:
            kaia.stop()


if __name__ == "__main__":
    main()

