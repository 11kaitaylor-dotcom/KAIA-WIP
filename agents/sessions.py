"""
KAIA Agent Sessions

Decides who a tool call is made *as*.

Before sessions, tool execution took a plain agent ID from the caller, so
whoever called the executor could name any agent and borrow its permissions.
Now the engine opens a session for an agent and keeps the real identity in a
private table. A tool call carries only the session handle. The executor asks
this manager which agent the handle belongs to and ignores everything else.

What this protects against
--------------------------
Identity can no longer be chosen by data. A language model's output is text
and numbers: it cannot name an agent ID, copy another agent's handle, or guess
a token, because the table is keyed by a 256-bit random secret that only the
handle holds.

What it does not protect against
--------------------------------
Code already running inside the KAIA process can call SessionManager.open()
itself. A session is not a defence against that. So whoever may open a session
is the next trust boundary: only KAIA's own host code may call
KAIAEngine.open_agent_session(), never anything fed by model output or tool
results. Authenticating that step belongs with CEO key provisioning.

Sessions live in memory only. They end when KAIA stops, after a time limit,
when explicitly ended, or when their agent is no longer active.
"""

import secrets
import threading
import time
from dataclasses import dataclass, field


class SessionError(PermissionError):
    """Raised when an agent session is missing, forged, ended or expired."""


@dataclass(frozen=True)
class AgentSession:
    """
    A handle to a live agent session.

    Only SessionManager.open() should create one. The agent_id field is for
    the holder's convenience: the executor never trusts it. The identity comes
    from the manager's table, keyed by the secret token.
    """

    agent_id: int
    token: str = field(repr=False)


class SessionManager:
    """Opens, resolves and ends agent sessions."""

    DEFAULT_TTL = 3600

    def __init__(self, agent_manager, ttl=DEFAULT_TTL, clock=time.monotonic):
        if ttl is not None and (
            isinstance(ttl, bool)
            or not isinstance(ttl, (int, float))
            or ttl <= 0
        ):
            raise ValueError(
                "Session lifetime must be positive, or None for no expiry."
            )

        self.agents = agent_manager
        self.ttl = ttl
        self._clock = clock
        self._lock = threading.RLock()

        # token -> (agent_id, expires_at or None)
        self._sessions = {}

    def open(self, agent_id):
        """Open a session for an existing, active agent."""

        if type(agent_id) is not int or agent_id <= 0:
            raise ValueError("Invalid agent ID.")

        agent = self.agents.get_agent(agent_id)

        if agent is None:
            raise ValueError("Agent does not exist.")

        if agent["status"] != "active":
            raise SessionError("Agent is not active.")

        token = secrets.token_urlsafe(32)
        now = self._clock()
        expires_at = None if self.ttl is None else now + self.ttl

        with self._lock:
            self._purge_expired(now)
            self._sessions[token] = (agent_id, expires_at)

        return AgentSession(agent_id, token)

    def resolve(self, session):
        """Return the agent ID a session belongs to, or raise SessionError."""

        if (
            not isinstance(session, AgentSession)
            or not isinstance(session.token, str)
        ):
            raise SessionError("A valid agent session is required.")

        with self._lock:
            record = self._sessions.get(session.token)

            if record is None:
                raise SessionError("Unknown or ended agent session.")

            agent_id, expires_at = record

            if expires_at is not None and self._clock() >= expires_at:
                del self._sessions[session.token]
                raise SessionError("Agent session has expired.")

        return agent_id

    def end(self, session):
        """End one session. Returns True if it was live."""

        if not isinstance(session, AgentSession):
            return False

        with self._lock:
            return self._sessions.pop(session.token, None) is not None

    def end_agent(self, agent_id):
        """End every session belonging to one agent. Returns the count."""

        with self._lock:
            tokens = [
                token
                for token, (owner, _) in self._sessions.items()
                if owner == agent_id
            ]

            for token in tokens:
                del self._sessions[token]

        return len(tokens)

    def active_sessions(self):
        """Number of sessions currently held (expired ones are purged)."""

        with self._lock:
            self._purge_expired(self._clock())
            return len(self._sessions)

    def close(self):
        """End every session. Used when KAIA shuts down."""

        with self._lock:
            self._sessions.clear()

    def _purge_expired(self, now):
        expired = [
            token
            for token, (_, expires_at) in self._sessions.items()
            if expires_at is not None and now >= expires_at
        ]

        for token in expired:
            del self._sessions[token]
