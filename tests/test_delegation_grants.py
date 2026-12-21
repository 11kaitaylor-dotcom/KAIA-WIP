import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from agents.authentication import AuthenticationManager
from agents.authority_manager import AuthorityError, AuthorityManager
from tests.helpers import (
    AuthorityTestCase,
    issue_delegation_grant,
    issue_grant,
    sign_challenge,
)

PERMISSION = "research.web"
DAY = 24 * 60 * 60


class DelegationGrantIssuingTests(unittest.TestCase):
    """The CEO signs a delegation; the authority issues a grant for it."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        self.ceo_key = Ed25519PrivateKey.generate()

        self.authentication = AuthenticationManager(
            self.ceo_key.public_key(),
            db_path=Path(temp.name) / "authentication.db",
        )
        self.addCleanup(self.authentication.close)

        self.authority = AuthorityManager(
            self.authentication,
            Ed25519PrivateKey.generate(),
        )

    def issue(self, action="delegate_permission", permission=PERMISSION,
              duration=3600):
        return issue_delegation_grant(
            self.authentication,
            self.authority,
            self.ceo_key,
            action,
            permission,
            duration if action == "delegate_permission" else None,
        )

    def challenge(self, action, scope, principal="CEO"):
        return self.authentication.create_challenge(
            principal, action, scope
        )

    def test_delegation_grant_names_kaia_the_permission_and_duration(self):
        payload = self.issue()["payload"]

        self.assertEqual(payload["action"], "delegate_permission")
        self.assertEqual(payload["target"], "KAIA")
        self.assertEqual(payload["permission"], PERMISSION)
        self.assertEqual(payload["duration"], 3600)
        self.assertEqual(payload["principal"], "CEO")

    def test_revocation_grant_carries_no_duration(self):
        payload = self.issue("revoke_delegation")["payload"]

        self.assertEqual(payload["action"], "revoke_delegation")
        self.assertEqual(payload["target"], "KAIA")
        self.assertIsNone(payload["duration"])

    def test_every_delegable_permission_can_be_delegated(self):
        from agents.permissions import KAIA_DELEGABLE_PERMISSIONS

        for permission in KAIA_DELEGABLE_PERMISSIONS:
            with self.subTest(permission=permission):
                self.issue(permission=permission)

    def test_ceo_only_permissions_cannot_be_delegated(self):
        from agents.permissions import CEO_ONLY_PERMISSIONS

        for permission in CEO_ONLY_PERMISSIONS:
            with self.subTest(permission=permission):
                with self.assertRaises(AuthorityError):
                    self.issue(permission=permission)

    def test_management_permission_cannot_be_delegated(self):
        with self.assertRaises(AuthorityError):
            self.issue(permission="agents.permissions.manage")

    def test_unknown_permission_is_rejected(self):
        with self.assertRaises(ValueError):
            self.issue(permission="made.up")

        with self.assertRaises(ValueError):
            self.issue("revoke_delegation", permission="made.up")

    def test_duration_bounds(self):
        self.issue(duration=AuthorityManager.MIN_DELEGATION_SECONDS)
        self.issue(duration=AuthorityManager.MAX_DELEGATION_SECONDS)

        for bad in (
            0,
            -1,
            AuthorityManager.MIN_DELEGATION_SECONDS - 1,
            AuthorityManager.MAX_DELEGATION_SECONDS + 1,
            3600.0,
            True,
            "3600",
            None,
        ):
            with self.subTest(duration=bad):
                with self.assertRaises(ValueError):
                    self.issue(duration=bad)

    def test_revocation_takes_no_duration(self):
        challenge = self.challenge(
            "revoke_delegation", f"{PERMISSION}:kaia"
        )

        with self.assertRaises(ValueError):
            self.authority.create_delegation_grant(
                challenge["challenge_id"],
                sign_challenge(challenge, self.ceo_key),
                "revoke_delegation",
                PERMISSION,
                3600,
            )

    def test_permission_actions_are_not_delegation_actions(self):
        for action in ("grant_permission", "revoke_permission", "other"):
            with self.subTest(action=action):
                with self.assertRaises(AuthorityError):
                    self.authority.create_delegation_grant(
                        "x", b"x", action, PERMISSION, 3600
                    )

    def test_challenge_for_another_duration_is_rejected(self):
        challenge = self.challenge(
            "delegate_permission", f"{PERMISSION}:kaia:ttl_60"
        )

        with self.assertRaises(AuthorityError):
            self.authority.create_delegation_grant(
                challenge["challenge_id"],
                sign_challenge(challenge, self.ceo_key),
                "delegate_permission",
                PERMISSION,
                90 * DAY,
            )

    def test_challenge_for_another_permission_is_rejected(self):
        challenge = self.challenge(
            "delegate_permission", "files.read:kaia:ttl_3600"
        )

        with self.assertRaises(AuthorityError):
            self.authority.create_delegation_grant(
                challenge["challenge_id"],
                sign_challenge(challenge, self.ceo_key),
                "delegate_permission",
                PERMISSION,
                3600,
            )

    def test_challenge_for_another_action_is_rejected(self):
        challenge = self.challenge(
            "revoke_delegation", f"{PERMISSION}:kaia"
        )

        with self.assertRaises(AuthorityError):
            self.authority.create_delegation_grant(
                challenge["challenge_id"],
                sign_challenge(challenge, self.ceo_key),
                "delegate_permission",
                PERMISSION,
                3600,
            )

    def test_a_staff_permission_challenge_cannot_make_a_delegation(self):
        challenge = self.challenge(
            "grant_permission", f"{PERMISSION}:agent_1"
        )

        with self.assertRaises(AuthorityError):
            self.authority.create_delegation_grant(
                challenge["challenge_id"],
                sign_challenge(challenge, self.ceo_key),
                "delegate_permission",
                PERMISSION,
                3600,
            )

    def test_challenge_cannot_be_reused(self):
        challenge = self.challenge(
            "delegate_permission", f"{PERMISSION}:kaia:ttl_3600"
        )
        signature = sign_challenge(challenge, self.ceo_key)

        self.authority.create_delegation_grant(
            challenge["challenge_id"],
            signature,
            "delegate_permission",
            PERMISSION,
            3600,
        )

        with self.assertRaises(AuthorityError):
            self.authority.create_delegation_grant(
                challenge["challenge_id"],
                signature,
                "delegate_permission",
                PERMISSION,
                3600,
            )

    def test_signature_from_another_key_is_rejected(self):
        challenge = self.challenge(
            "delegate_permission", f"{PERMISSION}:kaia:ttl_3600"
        )

        with self.assertRaises(AuthorityError):
            self.authority.create_delegation_grant(
                challenge["challenge_id"],
                sign_challenge(challenge, Ed25519PrivateKey.generate()),
                "delegate_permission",
                PERMISSION,
                3600,
            )

    def test_only_the_ceo_can_authorise_a_delegation(self):
        challenge = self.challenge(
            "delegate_permission",
            f"{PERMISSION}:kaia:ttl_3600",
            principal="KAIA",
        )

        with self.assertRaises(AuthorityError):
            self.authority.create_delegation_grant(
                challenge["challenge_id"],
                sign_challenge(challenge, self.ceo_key),
                "delegate_permission",
                PERMISSION,
                3600,
            )


class DelegationGrantVerificationTests(AuthorityTestCase):
    """Whoever consumes a delegation grant checks it independently."""

    def verify(self, grant, action="delegate_permission",
               permission=PERMISSION, public_key=None):
        return AuthorityManager.verify_delegation_grant(
            grant,
            public_key or self.authority.public_key,
            action,
            permission,
        )

    def test_valid_delegation_grant_returns_its_payload(self):
        grant = self.delegation_grant(
            "delegate_permission", PERMISSION, 3600
        )

        payload = self.verify(grant)

        self.assertEqual(payload["duration"], 3600)
        self.assertEqual(payload["target"], "KAIA")

    def test_valid_revocation_grant_is_accepted(self):
        grant = self.delegation_grant("revoke_delegation", PERMISSION)

        self.assertIsNone(
            self.verify(grant, "revoke_delegation")["duration"]
        )

    def test_wrong_action_is_rejected(self):
        grant = self.delegation_grant(
            "delegate_permission", PERMISSION, 3600
        )

        with self.assertRaises(AuthorityError):
            self.verify(grant, "revoke_delegation")

    def test_wrong_permission_is_rejected(self):
        grant = self.delegation_grant(
            "delegate_permission", PERMISSION, 3600
        )

        with self.assertRaises(AuthorityError):
            self.verify(grant, permission="files.read")

    def test_unsupported_expected_action_is_rejected(self):
        grant = self.delegation_grant(
            "delegate_permission", PERMISSION, 3600
        )

        with self.assertRaises(AuthorityError):
            self.verify(grant, "grant_permission")

    def test_tampered_duration_breaks_the_signature(self):
        grant = self.delegation_grant(
            "delegate_permission", PERMISSION, 60
        )
        grant["payload"]["duration"] = 90 * DAY

        with self.assertRaises(AuthorityError):
            self.verify(grant)

    def test_tampered_target_breaks_the_signature(self):
        grant = self.delegation_grant(
            "delegate_permission", PERMISSION, 3600
        )
        grant["payload"]["target"] = "someone else"

        with self.assertRaises(AuthorityError):
            self.verify(grant)

    def test_grant_signed_by_another_key_is_rejected(self):
        grant = self.forge_delegation_grant(
            signing_key=Ed25519PrivateKey.generate()
        )

        with self.assertRaises(AuthorityError):
            self.verify(grant)

    def test_wrong_public_key_is_rejected(self):
        grant = self.delegation_grant(
            "delegate_permission", PERMISSION, 3600
        )

        with self.assertRaises(AuthorityError):
            self.verify(
                grant,
                public_key=Ed25519PrivateKey.generate().public_key(),
            )

    def test_expired_grant_is_rejected(self):
        grant = self.forge_delegation_grant(expires_at=1)

        with self.assertRaises(AuthorityError):
            self.verify(grant)

    def test_grant_for_another_target_is_rejected(self):
        grant = self.forge_delegation_grant(target="STAFF")

        with self.assertRaises(AuthorityError):
            self.verify(grant)

    def test_non_ceo_principal_is_rejected(self):
        grant = self.forge_delegation_grant(principal="KAIA")

        with self.assertRaises(AuthorityError):
            self.verify(grant)

    def test_signed_but_out_of_range_duration_is_rejected(self):
        for bad in (0, 59, 90 * DAY + 1, 3600.0, True, "3600", None):
            with self.subTest(duration=bad):
                grant = self.forge_delegation_grant(duration=bad)

                with self.assertRaises(AuthorityError):
                    self.verify(grant)

    def test_revocation_with_a_duration_is_rejected(self):
        grant = self.forge_delegation_grant(
            action="revoke_delegation", duration=3600
        )

        with self.assertRaises(AuthorityError):
            self.verify(grant, "revoke_delegation")

    def test_signed_action_must_match_even_when_the_rest_fits(self):
        # Each of these has a valid duration, so only the action tells them
        # apart from a real delegation.
        for action in ("revoke_delegation", "grant_permission", "other"):
            with self.subTest(action=action):
                grant = self.forge_delegation_grant(
                    action=action, duration=3600
                )

                with self.assertRaises(AuthorityError):
                    self.verify(grant, "delegate_permission")

    def test_signed_revocation_cannot_be_read_as_a_delegation(self):
        grant = self.forge_delegation_grant(
            action="delegate_permission", duration=None
        )

        with self.assertRaises(AuthorityError):
            self.verify(grant, "revoke_delegation")

    def test_missing_grant_parts_are_rejected(self):
        for bad in (None, "grant", {}, {"payload": {}},
                    {"payload": {}, "signature": 5}):
            with self.subTest(grant=bad):
                with self.assertRaises(AuthorityError):
                    self.verify(bad)

    def test_malformed_signature_text_is_rejected(self):
        grant = self.delegation_grant(
            "delegate_permission", PERMISSION, 3600
        )
        grant["signature"] = "not base64 !!"

        with self.assertRaises(AuthorityError):
            self.verify(grant)

    def test_non_key_is_a_type_error(self):
        grant = self.delegation_grant(
            "delegate_permission", PERMISSION, 3600
        )

        with self.assertRaises(TypeError):
            self.verify(grant, public_key="not a key")

    def test_delegation_grant_is_not_a_permission_grant(self):
        grant = self.delegation_grant(
            "delegate_permission", PERMISSION, 3600
        )

        with self.assertRaises(AuthorityError):
            AuthorityManager.verify_grant(
                grant,
                self.authority.public_key,
                "grant_permission",
                self.staff_a,
                PERMISSION,
            )

    def test_permission_grant_is_not_a_delegation_grant(self):
        grant = issue_grant(
            self.authentication,
            self.authority,
            self.ceo_key,
            self.staff_a,
            "grant_permission",
            PERMISSION,
        )

        for action in ("delegate_permission", "revoke_delegation"):
            with self.subTest(action=action):
                with self.assertRaises(AuthorityError):
                    self.verify(grant, action)


if __name__ == "__main__":
    unittest.main()
