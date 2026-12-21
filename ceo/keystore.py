"""
KAIA CEO Keystore

Creates the CEO's two Ed25519 keys and keeps them encrypted on disk:

  ceo.key / ceo.pub      the CEO's identity: signs authentication challenges
  grant.key / grant.pub  the authority: signs grants once the CEO has
                         authenticated

Each private key is encrypted with a passphrase, using scrypt to derive the
key and ChaCha20-Poly1305 to encrypt and authenticate it. The settings and
the public key are authenticated along with the ciphertext, so changing any
of them makes the file refuse to open.

Only the CEO console opens these files. The engine never does: it reads the
.pub files and nothing else.

There is no recovery. A forgotten passphrase means starting again with new
keys.
"""

import base64
import binascii
import json
import os
import stat
import unicodedata
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from core.trust import encode_public_key, read_public_key

FORMAT = "kaia-key-v1"

# About 32 MiB and a fraction of a second on a phone. Raise it, never lower.
DEFAULT_KDF = {"n": 2 ** 15, "r": 8, "p": 1}

MIN_PASSPHRASE_LENGTH = 12

# Refuse to run a key file's settings if they would need more memory than
# this, so a damaged or hostile file cannot exhaust the device.
MAX_KDF_MEMORY = 256 * 1024 * 1024

MAX_KEY_FILE_BYTES = 4096

KEY_FILES = {
    "ceo": ("ceo.key", "ceo.pub"),
    "grant": ("grant.key", "grant.pub"),
}


class KeystoreError(Exception):
    """Raised when a key cannot be created, found, read or opened."""


class WrongPassphraseError(KeystoreError):
    """Raised when a key file does not open with the given passphrase."""


# Passphrases and encryption

def _normalise(passphrase):
    if not isinstance(passphrase, str):
        raise TypeError("A passphrase must be text.")

    # The same passphrase can be typed as different byte sequences on
    # different keyboards. Normalise so it always opens the file.
    return unicodedata.normalize("NFKC", passphrase)


def check_new_passphrase(passphrase):
    """Refuse a passphrase too short to protect a key file."""

    if len(_normalise(passphrase)) < MIN_PASSPHRASE_LENGTH:
        raise KeystoreError(
            f"Use a passphrase of at least {MIN_PASSPHRASE_LENGTH} "
            "characters. A short one can be guessed offline from a "
            "copy of the key file."
        )


def _b64(data):
    return base64.b64encode(data).decode("ascii")


def _unb64(text, length, name):
    if not isinstance(text, str):
        raise KeystoreError(f"Key file field '{name}' is not text.")

    try:
        data = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise KeystoreError(
            f"Key file field '{name}' is not valid base64."
        ) from exc

    if len(data) != length:
        raise KeystoreError(f"Key file field '{name}' has the wrong length.")

    return data


def _associated_data(header):
    """The header bytes that are authenticated with the ciphertext."""

    return json.dumps(
        header,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _derive_key(passphrase, salt, n, r, p):
    return Scrypt(
        salt=salt,
        length=32,
        n=n,
        r=r,
        p=p,
    ).derive(_normalise(passphrase).encode("utf-8"))


def _check_kdf(n, r, p):
    for value in (n, r, p):
        if type(value) is not int or value < 1:
            raise KeystoreError("Key file has invalid key settings.")

    if n < 2 or n & (n - 1):
        raise KeystoreError("Key file has invalid key settings.")

    if 128 * n * r > MAX_KDF_MEMORY or p > 16 or r > 32:
        raise KeystoreError("Key file settings need too much memory.")


def encrypt_key(private_key, passphrase, kdf=None):
    """Encrypt a private key. Returns a dictionary ready to save as JSON."""

    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("A valid Ed25519 private key is required.")

    kdf = dict(DEFAULT_KDF if kdf is None else kdf)
    _check_kdf(kdf["n"], kdf["r"], kdf["p"])

    seed = private_key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    public = private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )

    salt = os.urandom(16)
    nonce = os.urandom(12)

    header = {
        "format": FORMAT,
        "kdf": "scrypt",
        "n": kdf["n"],
        "r": kdf["r"],
        "p": kdf["p"],
        "salt": _b64(salt),
        "nonce": _b64(nonce),
        "public_key": _b64(public),
    }

    key = _derive_key(passphrase, salt, kdf["n"], kdf["r"], kdf["p"])

    ciphertext = ChaCha20Poly1305(key).encrypt(
        nonce,
        seed,
        _associated_data(header),
    )

    return {**header, "ciphertext": _b64(ciphertext)}


def decrypt_key(blob, passphrase):
    """Open an encrypted key. Raises WrongPassphraseError if it will not."""

    if not isinstance(blob, dict):
        raise KeystoreError("Key file is not valid.")

    expected = {
        "format", "kdf", "n", "r", "p",
        "salt", "nonce", "public_key", "ciphertext",
    }

    if set(blob) != expected:
        raise KeystoreError("Key file is not valid.")

    if blob["format"] != FORMAT or blob["kdf"] != "scrypt":
        raise KeystoreError("Key file format is not supported.")

    _check_kdf(blob["n"], blob["r"], blob["p"])

    salt = _unb64(blob["salt"], 16, "salt")
    nonce = _unb64(blob["nonce"], 12, "nonce")
    public = _unb64(blob["public_key"], 32, "public_key")
    ciphertext = _unb64(blob["ciphertext"], 48, "ciphertext")

    header = {k: v for k, v in blob.items() if k != "ciphertext"}

    key = _derive_key(passphrase, salt, blob["n"], blob["r"], blob["p"])

    try:
        seed = ChaCha20Poly1305(key).decrypt(
            nonce,
            ciphertext,
            _associated_data(header),
        )
    except InvalidTag as exc:
        raise WrongPassphraseError(
            "Wrong passphrase, or the key file is damaged."
        ) from exc

    private_key = Ed25519PrivateKey.from_private_bytes(seed)

    derived = private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )

    if derived != public:
        raise KeystoreError("Key file does not match its public key.")

    return private_key


# Files

def key_paths(home):
    """Where each key file lives inside the key folder."""

    home = Path(home)

    return {
        name: {"key": home / files[0], "pub": home / files[1]}
        for name, files in KEY_FILES.items()
    }


def _write_new_file(path, data, mode):
    """Create a file that must not exist, with the given permissions."""

    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        mode,
    )

    try:
        if os.name == "posix":
            os.fchmod(descriptor, mode)

        with os.fdopen(descriptor, "wb") as handle:
            descriptor = None
            handle.write(data)
    finally:
        if descriptor is not None:
            os.close(descriptor)


def create_keys(home, passphrase, kdf=None):
    """
    Create the CEO and grant keys in the key folder.

    Refuses to touch anything if a key file is already there. Returns the
    public keys. If writing fails part way, the files made are removed.
    """

    check_new_passphrase(passphrase)

    home = Path(home)
    paths = key_paths(home)

    home.mkdir(mode=0o700, parents=True, exist_ok=True)

    existing = [
        str(path)
        for pair in paths.values()
        for path in pair.values()
        if path.exists() or path.is_symlink()
    ]

    if existing:
        raise KeystoreError(
            "Keys already exist, so nothing was changed: "
            + ", ".join(existing)
        )

    keys = {
        name: Ed25519PrivateKey.generate() for name in paths
    }

    files = []

    for name, private_key in keys.items():
        blob = encrypt_key(private_key, passphrase, kdf)

        files.append(
            (
                paths[name]["key"],
                (json.dumps(blob, indent=2) + "\n").encode("ascii"),
                0o600,
            )
        )
        files.append(
            (
                paths[name]["pub"],
                (encode_public_key(private_key.public_key()) + "\n")
                .encode("ascii"),
                0o644,
            )
        )

    written = []

    try:
        for path, data, mode in files:
            _write_new_file(path, data, mode)
            written.append(path)

    except BaseException:
        for path in written:
            try:
                path.unlink()
            except OSError:
                pass

        raise

    return {name: key.public_key() for name, key in keys.items()}


def _read_key_blob(path):
    path = Path(path)

    try:
        info = path.stat()
    except FileNotFoundError as exc:
        raise KeystoreError(
            f"Key file {path} not found. Run 'init' first."
        ) from exc

    if os.name == "posix" and info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise KeystoreError(
            f"{path} can be read by other users. "
            f"Run: chmod 600 {path}"
        )

    if info.st_size > MAX_KEY_FILE_BYTES:
        raise KeystoreError(f"{path} is too large to be a key file.")

    try:
        with open(path, "r", encoding="ascii") as handle:
            return json.load(handle)
    except (OSError, ValueError) as exc:
        raise KeystoreError(f"{path} is not a valid key file.") from exc


def keys_present(home):
    """Which key files exist, without reading them."""

    return {
        name: {kind: path.exists() for kind, path in pair.items()}
        for name, pair in key_paths(home).items()
    }


def describe_keys(home):
    """
    Public details for each key, readable without the passphrase.

    The fingerprints come from the .pub files, which are what the engine
    trusts.
    """

    details = {}

    for name, pair in key_paths(home).items():
        entry = {"present": pair["pub"].exists() and pair["key"].exists()}

        if pair["pub"].exists():
            entry["public_key"] = read_public_key(pair["pub"])

        if pair["key"].exists() and os.name == "posix":
            mode = stat.S_IMODE(pair["key"].stat().st_mode)
            entry["private_mode"] = mode
            entry["private_mode_ok"] = not mode & 0o077

        details[name] = entry

    return details


def load_keys(home, passphrase):
    """
    Open both private keys with the passphrase.

    Returns (ceo_key, grant_key). Each must match the public key the
    engine trusts, so a mix-up cannot sign grants nothing will accept.
    """

    paths = key_paths(home)
    opened = {}

    for name in ("ceo", "grant"):
        blob = _read_key_blob(paths[name]["key"])

        try:
            opened[name] = decrypt_key(blob, passphrase)
        except WrongPassphraseError:
            if name == "grant":
                # The CEO key opened with this passphrase, so the passphrase
                # is right and it is this file that is wrong.
                raise KeystoreError(
                    "The grant key file does not open with the same "
                    "passphrase. It may be damaged or from another setup."
                ) from None

            raise

        trusted = read_public_key(paths[name]["pub"])

        if encode_public_key(opened[name].public_key()) != encode_public_key(
            trusted
        ):
            raise KeystoreError(
                f"{paths[name]['key'].name} does not match "
                f"{paths[name]['pub'].name}."
            )

    return opened["ceo"], opened["grant"]
