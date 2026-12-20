import tempfile
import unittest
from pathlib import Path

from agents.manager import AgentManager
from agents.sessions import AgentSession, SessionError, SessionManager
from tests.helpers import FakeClock


class SessionManagerTests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        self.agents = AgentManager(db_path=Path(temp.name) / "agents.db")
        self.addCleanup(self.agents.close)

        self.agent_a = self.agents.register_agent(
            "Staff A", "Research", "Research Specialist"
        )
        self.agent_b = self.agents.register_agent(
            "Staff B", "Research", "Research Specialist"
        )

        self.clock = FakeClock()
        self.sessions = SessionManager(
            self.agents,
            ttl=60,
            clock=self.clock,
        )

    # Opening

    def test_open_returns_a_session_for_an_active_agent(self):
        session = self.sessions.open(self.agent_a)

        self.assertIsInstance(session, AgentSession)
        self.assertEqual(session.agent_id, self.agent_a)
        self.assertEqual(self.sessions.resolve(session), self.agent_a)

    def test_tokens_are_long_and_unique(self):
        tokens = {
            self.sessions.open(self.agent_a).token for _ in range(20)
        }

        self.assertEqual(len(tokens), 20)
        self.assertTrue(all(len(token) >= 40 for token in tokens))

    def test_repr_does_not_reveal_the_token(self):
        session = self.sessions.open(self.agent_a)

        self.assertNotIn(session.token, repr(session))

    def test_unknown_agent_cannot_open_a_session(self):
        with self.assertRaises(ValueError):
            self.sessions.open(9999)

    def test_invalid_agent_ids_are_rejected(self):
        for bad in (0, -1, "1", None, True, 1.0):
            with self.subTest(agent_id=bad):
                with self.assertRaises(ValueError):
                    self.sessions.open(bad)

    def test_paused_or_retired_agent_cannot_open_a_session(self):
        for status in ("paused", "retired"):
            with self.subTest(status=status):
                self.agents.update_status(self.agent_b, status)

                with self.assertRaises(SessionError):
                    self.sessions.open(self.agent_b)

    # Resolving

    def test_anything_that_is_not_a_session_is_rejected(self):
        not_sessions = (
            self.agent_a,
            str(self.agent_a),
            None,
            object(),
            {"agent_id": self.agent_a, "token": "x"},
        )

        for bad in not_sessions:
            with self.subTest(value=bad):
                with self.assertRaises(SessionError):
                    self.sessions.resolve(bad)

    def test_forged_token_is_rejected(self):
        forged = AgentSession(self.agent_a, "not-a-real-token")

        with self.assertRaises(SessionError):
            self.sessions.resolve(forged)

    def test_the_token_decides_identity_not_the_agent_id_field(self):
        real = self.sessions.open(self.agent_a)
        tampered = AgentSession(self.agent_b, real.token)

        self.assertEqual(self.sessions.resolve(tampered), self.agent_a)

    def test_session_from_another_manager_is_rejected(self):
        other = SessionManager(self.agents, clock=self.clock)
        session = self.sessions.open(self.agent_a)

        with self.assertRaises(SessionError):
            other.resolve(session)

    # Ending

    def test_ending_a_session_stops_it_working(self):
        session = self.sessions.open(self.agent_a)

        self.assertTrue(self.sessions.end(session))

        with self.assertRaises(SessionError):
            self.sessions.resolve(session)

    def test_ending_twice_or_ending_junk_is_harmless(self):
        session = self.sessions.open(self.agent_a)

        self.sessions.end(session)

        self.assertFalse(self.sessions.end(session))
        self.assertFalse(self.sessions.end("junk"))
        self.assertFalse(self.sessions.end(None))

    def test_end_agent_ends_only_that_agents_sessions(self):
        a1 = self.sessions.open(self.agent_a)
        a2 = self.sessions.open(self.agent_a)
        b1 = self.sessions.open(self.agent_b)

        self.assertEqual(self.sessions.end_agent(self.agent_a), 2)

        for gone in (a1, a2):
            with self.assertRaises(SessionError):
                self.sessions.resolve(gone)

        self.assertEqual(self.sessions.resolve(b1), self.agent_b)

    def test_close_ends_every_session(self):
        sessions = [
            self.sessions.open(self.agent_a),
            self.sessions.open(self.agent_b),
        ]

        self.sessions.close()

        self.assertEqual(self.sessions.active_sessions(), 0)

        for session in sessions:
            with self.assertRaises(SessionError):
                self.sessions.resolve(session)

    # Expiry

    def test_session_expires_after_its_lifetime(self):
        session = self.sessions.open(self.agent_a)

        self.clock.advance(59)
        self.assertEqual(self.sessions.resolve(session), self.agent_a)

        self.clock.advance(1)

        with self.assertRaises(SessionError):
            self.sessions.resolve(session)

        self.assertEqual(self.sessions.active_sessions(), 0)

    def test_session_without_a_lifetime_never_expires(self):
        forever = SessionManager(
            self.agents,
            ttl=None,
            clock=self.clock,
        )
        session = forever.open(self.agent_a)

        self.clock.advance(10 ** 9)

        self.assertEqual(forever.resolve(session), self.agent_a)

    def test_opening_a_session_purges_expired_ones(self):
        self.sessions.open(self.agent_a)

        self.clock.advance(61)
        self.sessions.open(self.agent_b)

        self.assertEqual(self.sessions.active_sessions(), 1)

    def test_invalid_lifetimes_are_rejected(self):
        for bad in (0, -5, "60", True):
            with self.subTest(ttl=bad):
                with self.assertRaises(ValueError):
                    SessionManager(self.agents, ttl=bad)


if __name__ == "__main__":
    unittest.main()
