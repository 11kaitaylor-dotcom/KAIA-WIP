
"""
KAIA Core - Application Engine

Initialises and coordinates KAIA's core components.
"""

from core.identity import get_identity
from memory.store import MemoryStore


class KAIAEngine:
    """Central application controller for KAIA."""

    def __init__(self):
        self.identity = get_identity()
        self.running = False
        self.memory = None

    def start(self):
        """Initialise KAIA and connect its memory."""

        if self.running:
            print("KAIA is already running.")
            return

        print("\nInitialising KAIA...")

        self.memory = MemoryStore()
        self.running = True

        print(f"Welcome back. I am {self.identity['name']}.")
        print(f"Version: {self.identity['version']}")
        print(f"Operating role: {self.identity['role']}")
        print("Memory: CONNECTED")
        print("Core engine initialised successfully.")
        print("Status: ONLINE\n")

    def get_status(self):
        """Return the current application status."""

        return {
            "name": self.identity["name"],
            "version": self.identity["version"],
            "running": self.running,
            "memory_connected": self.memory is not None,
            "status": "ONLINE" if self.running else "OFFLINE",
        }

    def remember(self, category, content):
        """Save information to KAIA's memory."""

        if not self.running or self.memory is None:
            raise RuntimeError("KAIA is not running.")

        return self.memory.remember(category, content)

    def recall(self, search=None, category=None, limit=20):
        """Retrieve information from KAIA's memory."""

        if not self.running or self.memory is None:
            raise RuntimeError("KAIA is not running.")

        return self.memory.recall(
            search=search,
            category=category,
            limit=limit,
        )

    def stop(self):
        """Safely shut down KAIA."""

        if not self.running:
            print("KAIA is already offline.")
            return

        self.memory.close()
        self.memory = None
        self.running = False

        print("KAIA has shut down safely.")


def main():
    """Application entry point."""

    kaia = KAIAEngine()

    try:
        kaia.start()
        print("System status:", kaia.get_status())
    finally:
        kaia.stop()


if __name__ == "__main__":
    main()

