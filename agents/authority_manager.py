
"""
KAIA Authority Manager

Issues cryptographically signed, action-specific
permission grants after authentication.
"""

import base64
import json
import time
import secrets

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from agents.permissions import PERMISSION_CATALOG
from agents.authentication import AuthenticationManager


class AuthorityError(PermissionError):
    """Raised when an authority operation is rejected."""


class AuthorityManager:
    """Issues and verifies narrowly scoped authority grants."""

    ALLOWED_ACTIONS = {
        "grant_permission",
        "revoke_permission",
    }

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

        issued_at = int(time.time())

        payload = {
            "grant_id": secrets.token_urlsafe(32),
            "principal": "CEO",
            "action": action,
            "target_agent_id": target_agent_id,
            "permission": permission,
            "issued_at": issued_at,
            "expires_at": issued_at + self.grant_ttl,
        }

        signature = self.signing_key.sign(
            self._encode_payload(payload)
        )

        return {
            "payload": payload,
            "signature": base64.b64encode(
                signature
            ).decode("ascii"),
        }

    @staticmethod
    def verify_grant(
        grant,
        public_key,
        expected_action,
        target_agent_id,
        permission,
    ):
        """Verify a signed grant and its exact scope."""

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

        if payload.get("action") != expected_action:
            raise AuthorityError("Grant action mismatch.")

        if payload.get("target_agent_id") != target_agent_id:
            raise AuthorityError("Grant target mismatch.")

        if payload.get("permission") != permission:
            raise AuthorityError("Grant permission mismatch.")

        if not isinstance(payload.get("grant_id"), str):
            raise AuthorityError("Invalid grant identifier.")

        if type(payload.get("expires_at")) is not int:
            raise AuthorityError("Invalid grant expiry.")

        if time.time() >= payload["expires_at"]:
            raise AuthorityError("Grant has expired.")

        return True
