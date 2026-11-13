
"""
KAIA Core - Application Engine

Initialises and coordinates KAIA's core components.
"""

from core.identity import get_identity
from memory.store import MemoryStore
from core.tasks import TaskManager


class KAIAEngine:
    """Central application controller for KAIA."""

    def __init__(self):
        self.identity = get_identity()
        self.running = False
        self.memory = None
        self.tasks = None

    def start(self):
        """Initialise KAIA and connect its systems."""

        if self.running:
            print("KAIA is already running.")
            return

        print("\nInitialising KAIA...")

        try:
            self.memory = MemoryStore()
            self.tasks = TaskManager()
        except Exception:
            if self.memory is not None:
                self.memory.close()
                self.memory = None
            raise

        self.running = True

        print(f"Welcome back. I am {self.identity['name']}.")
        print(f"Version: {self.identity['version']}")
        print(f"Operating role: {self.identity['role']}")
        print("Memory: CONNECTED")
        print("Task management: CONNECTED")
        print("Core engine initialised successfully.")
        print("Status: ONLINE\n")

    def get_status(self):
        """Return the current application status."""

        return {
            "name": self.identity["name"],
            "version": self.identity["version"],
            "running": self.running,
            "memory_connected": self.memory is not None,
            "tasks_connected": self.tasks is not None,
            "status": "ONLINE" if self.running else "OFFLINE",
        }

    def _check_running(self):
        """Ensure KAIA is running before using its systems."""

        if not self.running:
            raise RuntimeError("KAIA is not running.")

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

    def stop(self):
        """Safely shut down KAIA."""

        if not self.running:
            print("KAIA is already offline.")
            return

        self.memory.close()
        self.tasks.close()

        self.memory = None
        self.tasks = None
        self.running = False

        print("KAIA has shut down safely.")


def main():
    """Application entry point."""

    kaia = KAIAEngine()

    try:
        kaia.start()
        print("System status:", kaia.get_status())
    finally:
        if kaia.running:
            kaia.stop()


if __name__ == "__main__":
    main()

