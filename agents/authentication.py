"""
KAIA Authentication

Creates and verifies persistent cryptographic authentication challenges.
"""

import json
import secrets
import sqlite3
import threading
import time

from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)


class AuthenticationError(PermissionError):
    """Raised when authentication fails."""


class AuthenticationManager:
    """Manages persistent, action-specific authentication challenges."""

    def __init__(self, public_key, challenge_ttl=120, db_path=None):
        if not isinstance(public_key, Ed25519PublicKey):
            raise TypeError("A valid Ed25519 public key is required.")

        if type(challenge_ttl) is not int or challenge_ttl <= 0:
            raise ValueError("Challenge lifetime must be positive.")

        if db_path is None:
            db_path = Path(__file__).with_name(
                "kaia_authentication.db"
            )

        self.public_key = public_key
        self.challenge_ttl = challenge_ttl
        self._lock = threading.RLock()

        self.connection = sqlite3.connect(
            str(db_path),
            timeout=10,
        )

        self.connection.execute("PRAGMA journal_mode = WAL")

        self._initialise()

    def _initialise(self):
        """Create persistent challenge storage."""

        self.connection.execute("""
            CREATE TABLE IF NOT EXISTS authentication_challenges (
                challenge_id TEXT PRIMARY KEY,
                principal TEXT NOT NULL,
                action TEXT NOT NULL,
                scope TEXT NOT NULL,
                nonce BLOB NOT NULL,
                expires_at REAL NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending'
                    CHECK(status IN (
                        'pending',
                        'consumed',
                        'expired'
                    )),
                created_at REAL NOT NULL
            )
        """)

        self.connection.commit()

    @staticmethod
    def encode_challenge(
        challenge_id,
        principal,
        action,
        scope,
        nonce,
    ):
        """Create an unambiguous message for cryptographic signing."""

        message = {
            "challenge_id": challenge_id,
            "principal": principal,
            "action": action,
            "scope": scope,
            "nonce": nonce.hex(),
        }

        return json.dumps(
            message,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

    def create_challenge(self, principal, action, scope):
        """Create and persist a unique authentication challenge."""

        if not all(
            isinstance(value, str) and value.strip()
            for value in (principal, action, scope)
        ):
            raise ValueError(
                "Challenge details must be non-empty strings."
            )

        challenge_id = secrets.token_urlsafe(32)
        nonce = secrets.token_bytes(32)
        created_at = time.time()
        expires_at = created_at + self.challenge_ttl

        with self._lock:
            with self.connection:
                self.connection.execute(
                    """
                    INSERT INTO authentication_challenges (
                        challenge_id,
                        principal,
                        action,
                        scope,
                        nonce,
                        expires_at,
                        created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        challenge_id,
                        principal,
                        action,
                        scope,
                        nonce,
                        expires_at,
                        created_at,
                    ),
                )

        return {
            "challenge_id": challenge_id,
            "principal": principal,
            "action": action,
            "scope": scope,
            "nonce": nonce,
            "expires_at": expires_at,
        }

    def verify_challenge(self, challenge_id, signature):
        """Verify and atomically consume a signed challenge."""

        if not isinstance(challenge_id, str) or not challenge_id:
            raise AuthenticationError("Invalid challenge identifier.")

        if not isinstance(signature, bytes):
            raise AuthenticationError("Invalid authentication signature.")

        with self._lock:
            self.connection.execute("BEGIN IMMEDIATE")

            try:
                challenge = self.connection.execute(
                    """
                    SELECT *
                    FROM authentication_challenges
                    WHERE challenge_id = ?
                    """,
                    (challenge_id,),
                ).fetchone()

                if challenge is None:
                    raise AuthenticationError(
                        "Unknown authentication challenge."
                    )

                if challenge[6] != "pending":
                    raise AuthenticationError(
                        "Authentication challenge already used or expired."
                    )

                if time.time() >= challenge[5]:
                    self.connection.execute(
                        """
                        UPDATE authentication_challenges
                        SET status = 'expired'
                        WHERE challenge_id = ?
                        """,
                        (challenge_id,),
                    )

                    self.connection.commit()

                    raise AuthenticationError(
                        "Authentication challenge expired."
                    )

                message = self.encode_challenge(
                    challenge[0],
                    challenge[1],
                    challenge[2],
                    challenge[3],
                    challenge[4],
                )

                try:
                    self.public_key.verify(signature, message)
                except InvalidSignature:
                    raise AuthenticationError(
                        "Authentication signature rejected."
                    )

                self.connection.execute(
                    """
                    UPDATE authentication_challenges
                    SET status = 'consumed'
                    WHERE challenge_id = ?
                      AND status = 'pending'
                    """,
                    (challenge_id,),
                )

                self.connection.commit()

                return {
                    "principal": challenge[1],
                    "action": challenge[2],
                    "scope": challenge[3],
                    "authenticated_at": time.time(),
                }

            except Exception:
                if self.connection.in_transaction:
                    self.connection.rollback()
                raise

    def close(self):
        """Close the authentication database."""

        with self._lock:
            self.connection.close()
