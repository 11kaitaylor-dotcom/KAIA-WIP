"""
KAIA Trust Anchors

The public half of KAIA's key handling. The engine only ever needs public
keys: the CEO's signing keys stay encrypted on disk and are opened only by
the CEO console (see the ceo package), never by the engine.

Keys live in KAIA's home folder, by default ~/.kaia, or the folder named by
the KAIA_HOME environment variable.
"""

import base64
import binascii
import hashlib
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)

PUBLIC_KEY_PREFIX = "ed25519:"
GRANT_PUBLIC_KEY_FILE = "grant.pub"


class TrustError(Exception):
    """Raised when a trusted key file is missing its shape or is invalid."""


def kaia_home(environ=None):
    """Return KAIA's key folder: $KAIA_HOME, or ~/.kaia."""

    environ = os.environ if environ is None else environ

    configured = environ.get("KAIA_HOME")

    if configured:
        return Path(configured).expanduser()

    return Path.home() / ".kaia"


def encode_public_key(public_key):
    """Write a public key as one line of text."""

    if not isinstance(public_key, Ed25519PublicKey):
        raise TypeError("A valid Ed25519 public key is required.")

    raw = public_key.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )

    return PUBLIC_KEY_PREFIX + base64.b64encode(raw).decode("ascii")


def decode_public_key(text):
    """Read a public key written by encode_public_key, strictly."""

    if not isinstance(text, str):
        raise TrustError("A public key must be text.")

    text = text.strip()

    if not text.startswith(PUBLIC_KEY_PREFIX):
        raise TrustError("Not a KAIA public key file.")

    encoded = text[len(PUBLIC_KEY_PREFIX):]

    try:
        raw = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise TrustError("Public key is not valid base64.") from exc

    if len(raw) != 32:
        raise TrustError("Public key has the wrong length.")

    return Ed25519PublicKey.from_public_bytes(raw)


def fingerprint(public_key):
    """
    A short fingerprint to compare by eye: the first 128 bits of the
    SHA-256 of the raw public key, as four groups of eight hex digits.
    """

    raw = public_key.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )

    digest = hashlib.sha256(raw).hexdigest()[:32]

    return " ".join(digest[i:i + 8] for i in range(0, 32, 8))


def read_public_key(path):
    """Read a public key file."""

    path = Path(path)

    try:
        with open(path, "r", encoding="ascii") as handle:
            text = handle.read(1024)
    except OSError as exc:
        raise TrustError(f"Cannot read {path}: {exc.strerror}.") from exc
    except UnicodeDecodeError as exc:
        raise TrustError(f"{path} is not a KAIA public key file.") from exc

    try:
        return decode_public_key(text)
    except TrustError as exc:
        raise TrustError(f"{path}: {exc}") from exc


def load_trusted_grant_key(home=None):
    """
    Load the public key the engine trusts to sign authority grants.

    Returns None if no key has been set up yet. A key file that exists but
    is damaged is an error, so a broken setup never silently runs with no
    trust anchor.
    """

    path = Path(home if home is not None else kaia_home())
    path = path / GRANT_PUBLIC_KEY_FILE

    if not path.exists():
        return None

    return read_public_key(path)
