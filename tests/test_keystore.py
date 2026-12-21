import copy
import json
import os
import stat
import tempfile
import unicodedata
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from ceo import keystore
from ceo.keystore import (
    DEFAULT_KDF,
    KeystoreError,
    WrongPassphraseError,
)
from core.trust import encode_public_key, read_public_key

# Cheap settings so the suite stays fast. One test uses the real defaults.
FAST = {"n": 1024, "r": 8, "p": 1}

PASSPHRASE = "correct horse battery staple"


def raw_seed(private_key):
    return private_key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )


def raw_public(public_key):
    return public_key.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )


class EncryptionTests(unittest.TestCase):

    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.blob = keystore.encrypt_key(self.key, PASSPHRASE, FAST)

    def test_round_trip_gives_the_same_key(self):
        opened = keystore.decrypt_key(self.blob, PASSPHRASE)

        self.assertEqual(raw_seed(opened), raw_seed(self.key))

        signature = opened.sign(b"message")
        self.key.public_key().verify(signature, b"message")

    def test_wrong_passphrase_is_refused(self):
        for wrong in (
            "correct horse battery stapl",
            "Correct horse battery staple",
            PASSPHRASE + " ",
            "",
        ):
            with self.subTest(passphrase=wrong):
                with self.assertRaises(WrongPassphraseError):
                    keystore.decrypt_key(self.blob, wrong)

    def test_the_private_key_is_not_in_the_file(self):
        text = json.dumps(self.blob)
        seed = raw_seed(self.key)

        import base64

        for form in (seed.hex(), base64.b64encode(seed).decode(),
                     base64.urlsafe_b64encode(seed).decode()):
            self.assertNotIn(form, text)

    def test_every_encryption_is_different(self):
        again = keystore.encrypt_key(self.key, PASSPHRASE, FAST)

        for field in ("salt", "nonce", "ciphertext"):
            self.assertNotEqual(self.blob[field], again[field])

    def test_changing_any_stored_value_breaks_the_file(self):
        def flip(text):
            return text[:-3] + ("AAA" if text[-3:] != "AAA" else "BBB")

        changes = {
            "ciphertext": flip,
            "salt": flip,
            "nonce": flip,
            "public_key": lambda text: keystore._b64(
                raw_public(Ed25519PrivateKey.generate().public_key())
            ),
            "n": lambda value: value * 2,
            "r": lambda value: value + 1,
            "p": lambda value: value + 1,
        }

        for field, change in changes.items():
            with self.subTest(field=field):
                tampered = copy.deepcopy(self.blob)
                tampered[field] = change(tampered[field])

                with self.assertRaises(KeystoreError):
                    keystore.decrypt_key(tampered, PASSPHRASE)

    def test_malformed_files_are_rejected(self):
        def with_field(name, value):
            blob = copy.deepcopy(self.blob)
            blob[name] = value
            return blob

        def without(name):
            blob = copy.deepcopy(self.blob)
            del blob[name]
            return blob

        extra = copy.deepcopy(self.blob)
        extra["extra"] = 1

        for label, bad in {
            "not a dict": [],
            "none": None,
            "unknown format": with_field("format", "other"),
            "unknown kdf": with_field("kdf", "pbkdf2"),
            "missing salt": without("salt"),
            "extra field": extra,
            "short salt": with_field("salt", "AAAA"),
            "bad base64": with_field("ciphertext", "!!!!"),
            "number as text": with_field("nonce", 5),
            "n not a power of two": with_field("n", 1000),
            "n zero": with_field("n", 0),
            "n float": with_field("n", 1024.0),
            "n bool": with_field("n", True),
            "r negative": with_field("r", -1),
        }.items():
            with self.subTest(case=label):
                with self.assertRaises(KeystoreError) as caught:
                    keystore.decrypt_key(bad, PASSPHRASE)

                # A damaged file is not a wrong passphrase: retrying the
                # passphrase cannot fix it.
                self.assertNotIsInstance(
                    caught.exception, WrongPassphraseError
                )

    def test_settings_needing_too_much_memory_are_refused_unrun(self):
        blob = copy.deepcopy(self.blob)
        blob["n"] = 2 ** 24

        with mock.patch.object(keystore, "_derive_key") as derive:
            with self.assertRaises(KeystoreError):
                keystore.decrypt_key(blob, PASSPHRASE)

        derive.assert_not_called()

        with self.assertRaises(KeystoreError):
            keystore.encrypt_key(self.key, PASSPHRASE, {"n": 2 ** 24,
                                                         "r": 8, "p": 1})

    def test_same_passphrase_typed_two_ways_opens_the_file(self):
        composed = unicodedata.normalize("NFC", "pässwörd – long enough")
        decomposed = unicodedata.normalize("NFD", composed)

        self.assertNotEqual(composed, decomposed)

        blob = keystore.encrypt_key(self.key, composed, FAST)

        keystore.decrypt_key(blob, decomposed)

    def test_non_text_passphrase_is_a_type_error(self):
        for bad in (None, b"bytes passphrase", 12345):
            with self.subTest(passphrase=bad):
                with self.assertRaises(TypeError):
                    keystore.encrypt_key(self.key, bad, FAST)

    def test_only_a_private_key_can_be_encrypted(self):
        with self.assertRaises(TypeError):
            keystore.encrypt_key(self.key.public_key(), PASSPHRASE, FAST)

    def test_default_settings_are_the_strong_ones(self):
        self.assertGreaterEqual(DEFAULT_KDF["n"], 2 ** 15)
        self.assertGreaterEqual(DEFAULT_KDF["r"], 8)

        blob = keystore.encrypt_key(self.key, PASSPHRASE)

        self.assertEqual(blob["n"], DEFAULT_KDF["n"])

        keystore.decrypt_key(blob, PASSPHRASE)


class PassphraseRuleTests(unittest.TestCase):

    def test_short_passphrases_are_refused(self):
        for short in ("", "short", "x" * 11):
            with self.subTest(passphrase=short):
                with self.assertRaises(KeystoreError):
                    keystore.check_new_passphrase(short)

    def test_long_enough_passphrases_are_accepted(self):
        keystore.check_new_passphrase("x" * 12)
        keystore.check_new_passphrase(PASSPHRASE)

    def test_non_text_is_a_type_error(self):
        with self.assertRaises(TypeError):
            keystore.check_new_passphrase(None)


class KeyFileTests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name) / "kaia-home"

    def create(self):
        return keystore.create_keys(self.home, PASSPHRASE, FAST)

    def contents(self):
        return {
            path.name: path.read_bytes()
            for path in sorted(self.home.iterdir())
        }

    def test_creates_both_keys_with_a_public_file_each(self):
        public_keys = self.create()

        self.assertEqual(
            sorted(self.contents()),
            ["ceo.key", "ceo.pub", "grant.key", "grant.pub"],
        )

        for name in ("ceo", "grant"):
            self.assertEqual(
                raw_public(read_public_key(self.home / f"{name}.pub")),
                raw_public(public_keys[name]),
            )

    def test_ceo_and_grant_keys_are_different(self):
        public_keys = self.create()

        self.assertNotEqual(
            raw_public(public_keys["ceo"]),
            raw_public(public_keys["grant"]),
        )

    @unittest.skipUnless(os.name == "posix", "needs POSIX permissions")
    def test_private_files_are_private_and_the_folder_closed(self):
        self.create()

        for name in ("ceo.key", "grant.key"):
            mode = stat.S_IMODE((self.home / name).stat().st_mode)
            self.assertEqual(mode & 0o077, 0, name)

        folder_mode = stat.S_IMODE(self.home.stat().st_mode)
        self.assertEqual(folder_mode & 0o077, 0)

    @unittest.skipUnless(os.name == "posix", "needs POSIX permissions")
    def test_strict_umask_does_not_break_creation(self):
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)

        self.create()

        self.assertEqual(
            len(keystore.load_keys(self.home, PASSPHRASE)), 2
        )

    def test_no_file_holds_a_private_key_in_the_clear(self):
        self.create()

        ceo_key, grant_key = keystore.load_keys(self.home, PASSPHRASE)
        files = self.contents()

        for key in (ceo_key, grant_key):
            seed = raw_seed(key)

            for data in files.values():
                self.assertNotIn(seed, data)
                self.assertNotIn(seed.hex().encode(), data)

    def test_keys_open_with_the_passphrase(self):
        public_keys = self.create()

        ceo_key, grant_key = keystore.load_keys(self.home, PASSPHRASE)

        self.assertEqual(
            raw_public(ceo_key.public_key()),
            raw_public(public_keys["ceo"]),
        )
        self.assertEqual(
            raw_public(grant_key.public_key()),
            raw_public(public_keys["grant"]),
        )

    def test_wrong_passphrase_does_not_open_them(self):
        self.create()

        with self.assertRaises(WrongPassphraseError):
            keystore.load_keys(self.home, "not the passphrase at all")

    def test_existing_keys_are_never_overwritten(self):
        self.create()
        before = self.contents()

        with self.assertRaises(KeystoreError):
            keystore.create_keys(self.home, "another long passphrase", FAST)

        self.assertEqual(self.contents(), before)

    def test_any_single_existing_file_blocks_creation(self):
        for name in ("ceo.key", "ceo.pub", "grant.key", "grant.pub"):
            with self.subTest(existing=name):
                self.home.mkdir(parents=True, exist_ok=True)
                (self.home / name).write_text("mine")

                with self.assertRaises(KeystoreError):
                    self.create()

                self.assertEqual(
                    [p.name for p in self.home.iterdir()], [name]
                )
                self.assertEqual((self.home / name).read_text(), "mine")

                (self.home / name).unlink()

    def test_a_dangling_symlink_blocks_creation(self):
        self.home.mkdir(parents=True)
        (self.home / "ceo.key").symlink_to(self.home / "elsewhere")

        with self.assertRaises(KeystoreError):
            self.create()

        self.assertFalse((self.home / "elsewhere").exists())

    def test_weak_passphrase_creates_nothing(self):
        with self.assertRaises(KeystoreError):
            keystore.create_keys(self.home, "short", FAST)

        self.assertFalse(self.home.exists())

    def test_failure_part_way_removes_what_was_written(self):
        real = keystore._write_new_file
        calls = []

        def fail_on_third(path, data, mode):
            calls.append(path)

            if len(calls) == 3:
                raise OSError("disk full")

            return real(path, data, mode)

        with mock.patch.object(keystore, "_write_new_file", fail_on_third):
            with self.assertRaises(OSError):
                self.create()

        self.assertEqual(len(calls), 3)
        self.assertEqual(self.contents(), {})

        # And creation can simply be run again afterwards.
        self.create()

    @unittest.skipUnless(os.name == "posix", "needs POSIX permissions")
    def test_loose_permissions_on_a_key_are_refused(self):
        self.create()

        os.chmod(self.home / "ceo.key", 0o644)

        with self.assertRaises(KeystoreError) as caught:
            keystore.load_keys(self.home, PASSPHRASE)

        self.assertIn("chmod 600", str(caught.exception))

    def test_missing_key_file_says_to_run_init(self):
        self.create()
        (self.home / "grant.key").unlink()

        with self.assertRaises(KeystoreError) as caught:
            keystore.load_keys(self.home, PASSPHRASE)

        self.assertIn("init", str(caught.exception))

    def test_key_that_does_not_match_its_public_file_is_refused(self):
        self.create()

        other = Ed25519PrivateKey.generate().public_key()
        (self.home / "grant.pub").write_text(encode_public_key(other) + "\n")

        with self.assertRaises(KeystoreError):
            keystore.load_keys(self.home, PASSPHRASE)

    def test_grant_key_with_another_passphrase_is_a_hard_error(self):
        self.create()

        replacement = keystore.encrypt_key(
            Ed25519PrivateKey.generate(),
            "a completely different one",
            FAST,
        )
        (self.home / "grant.key").write_text(json.dumps(replacement))
        os.chmod(self.home / "grant.key", 0o600)

        with self.assertRaises(KeystoreError) as caught:
            keystore.load_keys(self.home, PASSPHRASE)

        # Not the retryable wrong-passphrase error: the passphrase was right.
        self.assertNotIsInstance(caught.exception, WrongPassphraseError)

    def test_junk_and_oversized_key_files_are_refused(self):
        self.create()

        for data in (b"not json", b"[]", b"{" * 10, b"x" * 5000):
            with self.subTest(size=len(data)):
                (self.home / "ceo.key").write_bytes(data)
                os.chmod(self.home / "ceo.key", 0o600)

                with self.assertRaises(KeystoreError):
                    keystore.load_keys(self.home, PASSPHRASE)

    def test_an_oversized_key_file_is_not_even_parsed(self):
        self.create()

        big = '{"padding": "' + "x" * 10000 + '"}'
        (self.home / "ceo.key").write_text(big)
        os.chmod(self.home / "ceo.key", 0o600)

        with mock.patch.object(keystore.json, "load") as load:
            with self.assertRaises(KeystoreError):
                keystore.load_keys(self.home, PASSPHRASE)

        load.assert_not_called()

    def test_the_file_writer_itself_refuses_to_overwrite(self):
        # Creation checks first, but a file could appear in between.
        self.home.mkdir(parents=True)
        target = self.home / "ceo.key"
        target.write_bytes(b"original")

        with self.assertRaises(FileExistsError):
            keystore._write_new_file(target, b"replacement", 0o600)

        self.assertEqual(target.read_bytes(), b"original")

    def test_describe_needs_no_passphrase(self):
        public_keys = self.create()

        details = keystore.describe_keys(self.home)

        self.assertTrue(details["ceo"]["present"])
        self.assertTrue(details["grant"]["present"])
        self.assertEqual(
            raw_public(details["ceo"]["public_key"]),
            raw_public(public_keys["ceo"]),
        )

        if os.name == "posix":
            self.assertTrue(details["ceo"]["private_mode_ok"])

    def test_describe_before_creation_reports_nothing_present(self):
        details = keystore.describe_keys(self.home)

        self.assertFalse(details["ceo"]["present"])
        self.assertFalse(details["grant"]["present"])
        self.assertNotIn("public_key", details["ceo"])

    @unittest.skipUnless(os.name == "posix", "needs POSIX permissions")
    def test_describe_flags_a_loose_private_file(self):
        self.create()

        os.chmod(self.home / "grant.key", 0o640)

        details = keystore.describe_keys(self.home)

        self.assertFalse(details["grant"]["private_mode_ok"])
        self.assertTrue(details["ceo"]["private_mode_ok"])

    def test_presence_check_reads_nothing(self):
        self.assertFalse(
            any(
                present
                for pair in keystore.keys_present(self.home).values()
                for present in pair.values()
            )
        )

        self.create()

        self.assertTrue(
            all(
                present
                for pair in keystore.keys_present(self.home).values()
                for present in pair.values()
            )
        )

    def test_default_settings_are_what_gets_written(self):
        keystore.create_keys(self.home, PASSPHRASE)

        blob = json.loads((self.home / "ceo.key").read_text())

        self.assertEqual(blob["n"], DEFAULT_KDF["n"])


if __name__ == "__main__":
    unittest.main()
