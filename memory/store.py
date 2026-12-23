
"""
KAIA Core - Persistent Memory

Stores and retrieves information using SQLite.
"""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path


class MemoryStore:
    """Persistent storage for KAIA's memories."""

    def __init__(self, db_path=None):
        if db_path is None:
            db_path = Path(__file__).with_name("kaia_memory.db")

        self.connection = sqlite3.connect(str(db_path))
        self.connection.row_factory = sqlite3.Row

        self._initialise()

    def _initialise(self):
        """Create the memory database if necessary."""

        self.connection.execute("""
            CREATE TABLE IF NOT EXISTS memories (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                category TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        self.connection.commit()

    def remember(self, category, content):
        """Save a new memory and return its ID."""

        if not isinstance(category, str) or not isinstance(content, str):
            raise ValueError("Category and content must be text.")

        category = category.strip()
        content = content.strip()

        if not category or not content:
            raise ValueError("Category and content cannot be empty.")

        timestamp = datetime.now(timezone.utc).isoformat(
            timespec="seconds"
        )

        cursor = self.connection.execute(
            """
            INSERT INTO memories (category, content, created_at)
            VALUES (?, ?, ?)
            """,
            (category, content, timestamp)
        )

        self.connection.commit()
        return cursor.lastrowid

    def recall(self, search=None, category=None, limit=20):
        """Retrieve memories, optionally filtering the results."""

        if isinstance(limit, bool) or not isinstance(limit, int):
            raise ValueError("Limit must be a whole number.")

        if limit < 1:
            raise ValueError("Limit must be at least 1.")

        if search is not None and not isinstance(search, str):
            raise ValueError("Search must be text.")

        if category is not None and not isinstance(category, str):
            raise ValueError("Category must be text.")

        query = "SELECT * FROM memories WHERE 1=1"
        parameters = []

        if search:
            query += " AND content LIKE ? ESCAPE '\\'"
            parameters.append(f"%{self._escape_like(search)}%")

        if category:
            query += " AND category = ?"
            parameters.append(category)

        query += " ORDER BY id DESC LIMIT ?"
        parameters.append(limit)

        rows = self.connection.execute(
            query, parameters
        ).fetchall()

        return [dict(row) for row in rows]

    @staticmethod
    def _escape_like(text):
        """Make % and _ in a search match themselves, not any text."""

        return (
            text.replace("\\", "\\\\")
            .replace("%", "\\%")
            .replace("_", "\\_")
        )

    def close(self):
        """Close the database connection."""

        self.connection.close()

