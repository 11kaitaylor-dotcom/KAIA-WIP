import base64
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from core.trust import (
    GRANT_PUBLIC_KEY_FILE,
    TrustError,
    decode_public_key,
    encode_public_key,
    fingerprint,
    kaia_home,
    load_trusted_grant_key,
    read_public_key,
)


def raw(public_key):
    return public_key.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )


class PublicKeyTextTests(unittest.TestCase):

    def setUp(self):
        self.public_key = Ed25519PrivateKey.generate().public_key()

    def test_round_trip(self):
        text = encode_public_key(self.public_key)

        self.assertTrue(text.startswith("ed25519:"))
        self.assertEqual(
            raw(decode_public_key(text)),
            raw(self.public_key),
        )

    def test_surrounding_whitespace_is_allowed(self):
        text = "  " + encode_public_key(self.public_key) + "\n"

        self.assertEqual(
            raw(decode_public_key(text)),
            raw(self.public_key),
        )

    def test_malformed_text_is_rejected(self):
        good = encode_public_key(self.public_key)
        body = good[len("ed25519:"):]

        for bad in (
            "",
            "ed25519:",
            body,
            "rsa:" + body,
            "ed25519;" + body,
            "ssh-rsa " + body,
            "ED25519:" + body,
            "ed25519:" + body[:-4],
            "ed25519:" + body + "AAAA",
            "ed25519:not base64 !!",
            "ed25519:" + body[:10] + "\n" + body[10:],
            None,
            b"ed25519:" + body.encode(),
            5,
        ):
            with self.subTest(text=bad):
                with self.assertRaises(TrustError):
                    decode_public_key(bad)

    def test_a_private_key_is_not_accepted_as_a_public_one(self):
        private = Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()

        with self.assertRaises(TrustError):
            decode_public_key(private)

    def test_encoding_needs_a_public_key(self):
        with self.assertRaises(TypeError):
            encode_public_key(Ed25519PrivateKey.generate())

    def test_fingerprint_is_stable_short_and_distinct(self):
        first = fingerprint(self.public_key)

        self.assertEqual(first, fingerprint(self.public_key))
        self.assertEqual(len(first.split(" ")), 4)
        self.assertEqual(len(first.replace(" ", "")), 32)
        self.assertNotEqual(
            first,
            fingerprint(Ed25519PrivateKey.generate().public_key()),
        )


class TrustedKeyFileTests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.public_key = Ed25519PrivateKey.generate().public_key()

    def write(self, text, name=GRANT_PUBLIC_KEY_FILE):
        (self.home / name).write_text(text)

    def test_missing_key_is_none_not_an_error(self):
        self.assertIsNone(load_trusted_grant_key(self.home))

    def test_key_is_loaded(self):
        self.write(encode_public_key(self.public_key) + "\n")

        self.assertEqual(
            raw(load_trusted_grant_key(self.home)),
            raw(self.public_key),
        )

    def test_a_damaged_key_file_stops_start_up(self):
        for bad in ("", "garbage", "ed25519:AAAA"):
            with self.subTest(contents=bad):
                self.write(bad)

                with self.assertRaises(TrustError):
                    load_trusted_grant_key(self.home)

    def test_binary_junk_is_a_trust_error(self):
        (self.home / GRANT_PUBLIC_KEY_FILE).write_bytes(b"\xff\xfe\x00")

        with self.assertRaises(TrustError):
            load_trusted_grant_key(self.home)

    def test_unreadable_path_is_a_trust_error(self):
        with self.assertRaises(TrustError):
            read_public_key(self.home / "nothing.pub")

        with self.assertRaises(TrustError):
            read_public_key(self.home)  # a directory

    def test_oversized_file_is_not_read_whole(self):
        self.write("ed25519:" + "A" * 100000)

        with self.assertRaises(TrustError):
            load_trusted_grant_key(self.home)


class HomeFolderTests(unittest.TestCase):

    def test_environment_variable_wins(self):
        self.assertEqual(
            kaia_home({"KAIA_HOME": "/tmp/somewhere"}),
            Path("/tmp/somewhere"),
        )

    def test_default_is_dot_kaia_in_the_home_folder(self):
        self.assertEqual(kaia_home({}), Path.home() / ".kaia")

    def test_empty_variable_means_default(self):
        self.assertEqual(
            kaia_home({"KAIA_HOME": ""}),
            Path.home() / ".kaia",
        )


if __name__ == "__main__":
    unittest.main()
