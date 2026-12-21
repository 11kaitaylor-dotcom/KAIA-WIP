
"""
KAIA Authority Manager

Issues cryptographically signed, action-specific
authority grants after authentication.

There are two kinds of grant, and each is signed for one action only:

  * Permission grants (grant_permission / revoke_permission) let the CEO
    change one permission of one agent.
  * Delegation grants (delegate_permission / revoke_delegation) let the CEO
    give KAIA, or take back, the authority to grant one permission to staff
    for a limited time.

A grant for one action can never be used for another: the action is part of
the signed payload and is checked again where the grant is consumed.
"""

import base64
import json
import time
import secrets

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from agents.permissions import (
    KAIA_DELEGABLE_PERMISSIONS,
    PERMISSION_CATALOG,
)
from agents.authentication import AuthenticationManager


class AuthorityError(PermissionError):
    """Raised when an authority operation is rejected."""


class AuthorityManager:
    """Issues and verifies narrowly scoped authority grants."""

    ALLOWED_ACTIONS = {
        "grant_permission",
        "revoke_permission",
    }

    DELEGATION_ACTIONS = {
        "delegate_permission",
        "revoke_delegation",
    }

    MIN_DELEGATION_SECONDS = 60
    MAX_DELEGATION_SECONDS = 90 * 24 * 60 * 60

    def __init__(
        self,
        authentication_manager,
        signing_key,
        grant_ttl=120,
    ):
        if not isinstance(
            authentication_manager,
            AuthenticationManager,
        ):
            raise TypeError(
                "A valid AuthenticationManager is required."
            )

        if not isinstance(signing_key, Ed25519PrivateKey):
            raise TypeError(
                "A valid Ed25519 private signing key is required."
            )

        if type(grant_ttl) is not int or grant_ttl <= 0:
            raise ValueError(
                "Grant lifetime must be positive."
            )

        self.authentication_manager = authentication_manager
        self.signing_key = signing_key
        self.public_key = signing_key.public_key()
        self.grant_ttl = grant_ttl

    @staticmethod
    def _encode_payload(payload):
        """Encode grant data consistently for signing."""

        return json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

    def _authenticate_ceo(
        self,
        challenge_id,
        authentication_signature,
        action,
        expected_scope,
    ):
        """Verify the CEO signed exactly this action and scope."""

        try:
            authentication = (
                self.authentication_manager.verify_challenge(
                    challenge_id,
                    authentication_signature,
                )
            )
        except PermissionError as exc:
            raise AuthorityError(
                "Authentication was rejected."
            ) from exc

        if authentication["principal"] != "CEO":
            raise AuthorityError(
                "CEO authentication is required."
            )

        if authentication["action"] != action:
            raise AuthorityError(
                "Authenticated action does not match the request."
            )

        if authentication["scope"] != expected_scope:
            raise AuthorityError(
                "Authenticated scope does not match the request."
            )

    def _issue(self, fields):
        """Sign a grant payload made of the given fields."""

        issued_at = int(time.time())

        payload = {
            "grant_id": secrets.token_urlsafe(32),
            "principal": "CEO",
            "issued_at": issued_at,
            "expires_at": issued_at + self.grant_ttl,
        }
        payload.update(fields)

        signature = self.signing_key.sign(
            self._encode_payload(payload)
        )

        return {
            "payload": payload,
            "signature": base64.b64encode(
                signature
            ).decode("ascii"),
        }

    def create_grant(
        self,
        challenge_id,
        authentication_signature,
        action,
        target_agent_id,
        permission,
    ):
        """Authenticate the CEO and issue a signed grant."""

        if action not in self.ALLOWED_ACTIONS:
            raise AuthorityError("Unsupported authority action.")

        if type(target_agent_id) is not int or target_agent_id <= 0:
            raise ValueError("Invalid target agent ID.")

        if permission not in PERMISSION_CATALOG:
            raise ValueError("Unknown permission.")

        expected_scope = (
            f"{permission}:agent_{target_agent_id}"
        )

        self._authenticate_ceo(
            challenge_id,
            authentication_signature,
            action,
            expected_scope,
        )

        return self._issue(
            {
                "action": action,
                "target_agent_id": target_agent_id,
                "permission": permission,
            }
        )

    def create_delegation_grant(
        self,
        challenge_id,
        authentication_signature,
        action,
        permission,
        duration=None,
    ):
        """
        Authenticate the CEO and issue a signed grant of authority to KAIA.

        "delegate_permission" lets KAIA grant one permission to staff for
        `duration` seconds. "revoke_delegation" takes that authority back.
        Only the permissions KAIA is allowed to delegate can be delegated.
        """

        if action not in self.DELEGATION_ACTIONS:
            raise AuthorityError("Unsupported delegation action.")

        if permission not in PERMISSION_CATALOG:
            raise ValueError("Unknown permission.")

        if action == "delegate_permission":
            if permission not in KAIA_DELEGABLE_PERMISSIONS:
                raise AuthorityError(
                    "Only KAIA-delegable permissions "
                    "can be delegated to KAIA."
                )

            if not self._valid_duration(duration):
                raise ValueError(
                    "Delegation duration must be a whole number of "
                    "seconds from "
                    f"{self.MIN_DELEGATION_SECONDS} to "
                    f"{self.MAX_DELEGATION_SECONDS}."
                )

            expected_scope = f"{permission}:kaia:ttl_{duration}"

        else:
            if duration is not None:
                raise ValueError(
                    "Revoking a delegation takes no duration."
                )

            expected_scope = f"{permission}:kaia"

        self._authenticate_ceo(
            challenge_id,
            authentication_signature,
            action,
            expected_scope,
        )

        return self._issue(
            {
                "action": action,
                "target": "KAIA",
                "permission": permission,
                "duration": duration,
            }
        )

    @classmethod
    def _valid_duration(cls, duration):
        return (
            type(duration) is int
            and cls.MIN_DELEGATION_SECONDS
            <= duration
            <= cls.MAX_DELEGATION_SECONDS
        )

    @staticmethod
    def _open_signed_grant(grant, public_key):
        """
        Check a grant's signature, principal, identifier and expiry.

        Returns the payload. The caller still has to check that the grant is
        for the action, target and permission it is being used for.
        """

        if not isinstance(public_key, Ed25519PublicKey):
            raise TypeError("A valid public key is required.")

        if not isinstance(grant, dict):
            raise AuthorityError("Invalid grant.")

        payload = grant.get("payload")
        signature_text = grant.get("signature")

        if not isinstance(payload, dict):
            raise AuthorityError("Invalid grant payload.")

        if not isinstance(signature_text, str):
            raise AuthorityError("Invalid grant signature.")

        try:
            signature = base64.b64decode(
                signature_text,
                validate=True,
            )

            public_key.verify(
                signature,
                AuthorityManager._encode_payload(payload),
            )

        except Exception as exc:
            raise AuthorityError(
                "Grant signature verification failed."
            ) from exc

        if payload.get("principal") != "CEO":
            raise AuthorityError("Invalid grant principal.")

        if not isinstance(payload.get("grant_id"), str):
            raise AuthorityError("Invalid grant identifier.")

        if type(payload.get("expires_at")) is not int:
            raise AuthorityError("Invalid grant expiry.")

        if time.time() >= payload["expires_at"]:
            raise AuthorityError("Grant has expired.")

        return payload

    @staticmethod
    def verify_grant(
        grant,
        public_key,
        expected_action,
        target_agent_id,
        permission,
    ):
        """Verify a signed grant and its exact scope."""

        payload = AuthorityManager._open_signed_grant(
            grant,
            public_key,
        )

        if payload.get("action") != expected_action:
            raise AuthorityError("Grant action mismatch.")

        if payload.get("target_agent_id") != target_agent_id:
            raise AuthorityError("Grant target mismatch.")

        if payload.get("permission") != permission:
            raise AuthorityError("Grant permission mismatch.")

        return True

    @staticmethod
    def verify_delegation_grant(
        grant,
        public_key,
        expected_action,
        permission,
    ):
        """Verify a signed delegation grant. Returns its payload."""

        if expected_action not in AuthorityManager.DELEGATION_ACTIONS:
            raise AuthorityError("Unsupported delegation action.")

        payload = AuthorityManager._open_signed_grant(
            grant,
            public_key,
        )

        if payload.get("action") != expected_action:
            raise AuthorityError("Grant action mismatch.")

        if payload.get("target") != "KAIA":
            raise AuthorityError("Grant target mismatch.")

        if payload.get("permission") != permission:
            raise AuthorityError("Grant permission mismatch.")

        duration = payload.get("duration")

        if expected_action == "delegate_permission":
            if not AuthorityManager._valid_duration(duration):
                raise AuthorityError("Invalid delegation duration.")

        elif duration is not None:
            raise AuthorityError("Invalid delegation duration.")

        return payload
