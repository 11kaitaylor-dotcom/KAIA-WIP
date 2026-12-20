import tempfile
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from agents.authentication import AuthenticationManager
from agents.authority_manager import (
    AuthorityError,
    AuthorityManager,
)
from tests.helpers import issue_grant, sign_challenge


class AuthorityManagerTests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        self.ceo_key = Ed25519PrivateKey.generate()
        self.grant_key = Ed25519PrivateKey.generate()

        self.authentication = AuthenticationManager(
            self.ceo_key.public_key(),
            db_path=Path(temp.name) / "authentication.db",
        )
        self.addCleanup(self.authentication.close)

        self.authority = AuthorityManager(
            self.authentication,
            self.grant_key,
        )

    def grant(self, agent_id=1, permission="research.web",
              action="grant_permission", authority=None):
        return issue_grant(
            self.authentication,
            authority or self.authority,
            self.ceo_key,
            agent_id,
            action,
            permission,
        )

    def verify(self, grant, agent_id=1, permission="research.web",
               action="grant_permission"):
        return AuthorityManager.verify_grant(
            grant,
            self.authority.public_key,
            action,
            agent_id,
            permission,
        )

    def test_valid_ceo_grant_is_accepted(self):
        self.assertTrue(self.verify(self.grant()))

    def test_invalid_authentication_signature_is_rejected(self):
        challenge = self.authentication.create_challenge(
            "CEO",
            "grant_permission",
            "research.web:agent_2",
        )
        wrong_key = Ed25519PrivateKey.generate()

        with self.assertRaises(AuthorityError):
            self.authority.create_grant(
                challenge["challenge_id"],
                sign_challenge(challenge, wrong_key),
                "grant_permission",
                2,
                "research.web",
            )

    def test_tampered_grant_is_rejected(self):
        grant = self.grant()

        tampered = {
            "payload": dict(grant["payload"]),
            "signature": grant["signature"],
        }
        tampered["payload"]["permission"] = "finance.transact"

        with self.assertRaises(AuthorityError):
            self.verify(tampered, permission="finance.transact")

    def test_grant_for_another_agent_is_rejected(self):
        grant = self.grant(agent_id=1)

        with self.assertRaises(AuthorityError):
            self.verify(grant, agent_id=2)

    def test_grant_for_another_permission_is_rejected(self):
        grant = self.grant(permission="research.web")

        with self.assertRaises(AuthorityError):
            self.verify(grant, permission="files.read")

    def test_expired_grant_is_rejected(self):
        short_lived = AuthorityManager(
            self.authentication,
            self.grant_key,
            grant_ttl=1,
        )

        grant = self.grant(agent_id=3, authority=short_lived)

        time.sleep(1.1)

        with self.assertRaises(AuthorityError):
            self.verify(grant, agent_id=3)

    def test_authenticated_action_must_match_requested_action(self):
        challenge = self.authentication.create_challenge(
            "CEO",
            "revoke_permission",
            "research.web:agent_4",
        )

        with self.assertRaises(AuthorityError):
            self.authority.create_grant(
                challenge["challenge_id"],
                sign_challenge(challenge, self.ceo_key),
                "grant_permission",
                4,
                "research.web",
            )


if __name__ == "__main__":
    unittest.main()
