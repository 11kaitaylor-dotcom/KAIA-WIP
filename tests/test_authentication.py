import tempfile
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from agents.authentication import (
    AuthenticationError,
    AuthenticationManager,
)
from tests.helpers import sign_challenge


class AuthenticationTests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        self.db_path = Path(temp.name) / "authentication.db"
        self.private_key = Ed25519PrivateKey.generate()
        self.public_key = self.private_key.public_key()

        self.manager = AuthenticationManager(
            self.public_key,
            db_path=self.db_path,
        )
        self.addCleanup(self.manager.close)

    def new_challenge(self, action="grant_permission", agent="agent_1"):
        return self.manager.create_challenge(
            "CEO",
            action,
            f"research.web:{agent}",
        )

    def test_valid_signature_is_accepted(self):
        challenge = self.new_challenge()

        result = self.manager.verify_challenge(
            challenge["challenge_id"],
            sign_challenge(challenge, self.private_key),
        )

        self.assertEqual(result["principal"], "CEO")
        self.assertEqual(result["action"], "grant_permission")
        self.assertEqual(result["scope"], "research.web:agent_1")

    def test_invalid_signature_is_rejected(self):
        challenge = self.new_challenge()
        wrong_key = Ed25519PrivateKey.generate()

        with self.assertRaises(AuthenticationError):
            self.manager.verify_challenge(
                challenge["challenge_id"],
                sign_challenge(challenge, wrong_key),
            )

    def test_replayed_challenge_is_rejected(self):
        challenge = self.new_challenge(action="revoke_permission")
        signature = sign_challenge(challenge, self.private_key)

        self.manager.verify_challenge(
            challenge["challenge_id"],
            signature,
        )

        with self.assertRaises(AuthenticationError):
            self.manager.verify_challenge(
                challenge["challenge_id"],
                signature,
            )

    def test_expired_challenge_is_rejected(self):
        challenge = self.new_challenge(agent="agent_3")

        self.manager.connection.execute(
            """
            UPDATE authentication_challenges
            SET expires_at = ?
            WHERE challenge_id = ?
            """,
            (time.time() - 1, challenge["challenge_id"]),
        )
        self.manager.connection.commit()

        with self.assertRaises(AuthenticationError):
            self.manager.verify_challenge(
                challenge["challenge_id"],
                sign_challenge(challenge, self.private_key),
            )

    def test_unknown_challenge_id_is_rejected(self):
        challenge = self.new_challenge(agent="agent_4")
        signature = sign_challenge(challenge, self.private_key)

        with self.assertRaises(AuthenticationError):
            self.manager.verify_challenge(
                "tampered-challenge-id",
                signature,
            )

    def test_challenge_survives_a_restart(self):
        challenge = self.new_challenge(agent="agent_5")
        signature = sign_challenge(challenge, self.private_key)

        self.manager.close()

        restarted = AuthenticationManager(
            self.public_key,
            db_path=self.db_path,
        )
        self.addCleanup(restarted.close)

        result = restarted.verify_challenge(
            challenge["challenge_id"],
            signature,
        )

        self.assertEqual(result["principal"], "CEO")


if __name__ == "__main__":
    unittest.main()
