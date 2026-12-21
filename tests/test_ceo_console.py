import os
import stat
import tempfile
import unittest
from pathlib import Path

from agents.manager import AgentManager
from agents.permission_manager import PermissionManager
from agents.permissions import (
    CEO_ONLY_PERMISSIONS,
    KAIA_DELEGABLE_PERMISSIONS,
    PERMISSION_CATALOG,
)
from agents.authority_manager import AuthorityError
from ceo import keystore
from ceo.console import Console, ConsoleError
from ceo.keystore import KeystoreError
from core.trust import (
    encode_public_key,
    fingerprint,
    load_trusted_grant_key,
    read_public_key,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from tests.helpers import FakeClock

FAST = {"n": 1024, "r": 8, "p": 1}
PASSPHRASE = "correct horse battery staple"
HOUR = 3600
DAY = 86400


class Script:
    """Scripted answers. Any prompt it was not told to expect fails."""

    def __init__(self, passphrases=(), confirms=()):
        self.passphrases = list(passphrases)
        self.confirms = list(confirms)
        self.prompts = []

    def passphrase(self, prompt):
        self.prompts.append(("passphrase", prompt))

        if not self.passphrases:
            raise AssertionError(f"Unexpected passphrase prompt: {prompt}")

        return self.passphrases.pop(0)

    def confirm(self, prompt):
        self.prompts.append(("confirm", prompt))

        if not self.confirms:
            raise AssertionError(f"Unexpected confirmation: {prompt}")

        return self.confirms.pop(0)

    def asked(self):
        return [kind for kind, _ in self.prompts]


class ConsoleTestCase(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        self.home = Path(temp.name) / "kaia-home"
        self.db_path = Path(temp.name) / "agents.db"
        self.clock = FakeClock()
        self.lines = []

        agents = AgentManager(db_path=self.db_path)
        self.staff_a = agents.register_agent(
            "Staff A", "Research", "Research Specialist"
        )
        self.staff_b = agents.register_agent(
            "Staff B", "Research", "Research Specialist"
        )
        agents.close()

    def console(self, script=None, **kwargs):
        script = script or Script()
        self.script = script

        return Console(
            home=self.home,
            agent_db_path=self.db_path,
            ask_passphrase=script.passphrase,
            ask_confirm=script.confirm,
            out=self.lines.append,
            kdf=FAST,
            clock=self.clock,
            **kwargs,
        )

    def make_keys(self):
        return keystore.create_keys(self.home, PASSPHRASE, FAST)

    def approved(self, passphrases=(PASSPHRASE,)):
        return Script(passphrases=passphrases, confirms=["yes"])

    def output(self):
        return "\n".join(self.lines)

    def permissions(self):
        manager = PermissionManager(
            db_path=self.db_path,
            clock=self.clock,
        )
        self.addCleanup(manager.close)
        return manager

    def held(self, agent_id, permission="research.web"):
        return self.permissions().check_permission(agent_id, permission)

    def database_state(self):
        manager = self.permissions()

        return (
            manager.get_audit_log(),
            manager.list_delegations(active_only=False),
            manager.get_delegation_audit(),
            [
                manager.list_permissions(agent_id)
                for agent_id in (self.staff_a, self.staff_b)
            ],
        )


class SetUpTests(ConsoleTestCase):

    def test_init_creates_keys_and_prints_both_fingerprints(self):
        script = Script(passphrases=[PASSPHRASE, PASSPHRASE])

        self.console(script).init()

        ceo_pub = read_public_key(self.home / "ceo.pub")
        grant_pub = read_public_key(self.home / "grant.pub")

        self.assertIn(fingerprint(ceo_pub), self.output())
        self.assertIn(fingerprint(grant_pub), self.output())
        self.assertIn("no recovery", self.output())

        keystore.load_keys(self.home, PASSPHRASE)

    def test_the_engine_can_find_the_grant_key_init_made(self):
        self.console(Script(passphrases=[PASSPHRASE] * 2)).init()

        trusted = load_trusted_grant_key(self.home)
        _, grant_key = keystore.load_keys(self.home, PASSPHRASE)

        self.assertEqual(
            encode_public_key(trusted),
            encode_public_key(grant_key.public_key()),
        )

    def test_short_passphrase_creates_nothing(self):
        script = Script(passphrases=["short"])

        with self.assertRaises(KeystoreError):
            self.console(script).init()

        self.assertFalse(self.home.exists())
        self.assertEqual(script.asked(), ["passphrase"])

    def test_mismatched_passphrases_create_nothing(self):
        script = Script(passphrases=[PASSPHRASE, PASSPHRASE + "x"])

        with self.assertRaises(ConsoleError):
            self.console(script).init()

        self.assertFalse(self.home.exists())

    def test_init_will_not_replace_existing_keys(self):
        self.make_keys()
        before = {
            path.name: path.read_bytes() for path in self.home.iterdir()
        }

        with self.assertRaises(ConsoleError):
            self.console(Script()).init()  # any prompt would fail

        self.assertEqual(
            {path.name: path.read_bytes() for path in self.home.iterdir()},
            before,
        )

    def test_status_before_and_after_init(self):
        self.console().status()

        self.assertIn("CEO key: not set up", self.output())
        self.assertIn("python3 -m ceo init", self.output())

        self.lines.clear()
        public_keys = self.make_keys()

        self.console().status()

        self.assertIn(fingerprint(public_keys["ceo"]), self.output())
        self.assertIn(fingerprint(public_keys["grant"]), self.output())
        self.assertNotIn("WARNING", self.output())
        self.assertNotIn("not set up", self.output())

    @unittest.skipUnless(os.name == "posix", "needs POSIX permissions")
    def test_status_warns_about_a_loose_key_file(self):
        self.make_keys()
        os.chmod(self.home / "grant.key", 0o644)

        self.console().status()

        self.assertIn("WARNING", self.output())

    def test_status_reports_a_damaged_public_key(self):
        self.make_keys()
        (self.home / "ceo.pub").write_text("garbage")

        with self.assertRaises(ConsoleError):
            self.console().status()

    def test_permission_list_names_every_permission_once(self):
        self.console().permissions_catalogue()

        listed = [
            line.strip()
            for line in self.lines
            if line.startswith("  ")
        ]

        self.assertEqual(sorted(listed), sorted(PERMISSION_CATALOG))

    def test_read_only_commands_never_ask_for_anything(self):
        self.make_keys()
        console = self.console(Script())  # any prompt would fail

        console.status()
        console.show()
        console.permissions_catalogue()

        self.assertEqual(self.script.prompts, [])


class GrantTests(ConsoleTestCase):

    def setUp(self):
        super().setUp()
        self.make_keys()

    def test_grant_gives_the_agent_the_permission(self):
        self.console(self.approved()).grant(self.staff_a, "research.web")

        self.assertTrue(self.held(self.staff_a))
        self.assertFalse(self.held(self.staff_b))

        held = self.permissions().list_permissions(self.staff_a)

        self.assertEqual(held[0]["granted_by"], "CEO")
        self.assertIsNone(held[0]["expires_at"])
        self.assertIn("Done", self.output())

    def test_the_challenge_store_lives_in_the_key_folder(self):
        root = Path(__file__).resolve().parents[1]
        strays = lambda: sorted(  # noqa: E731
            str(path) for path in root.rglob("kaia_authentication.db*")
        )
        before = strays()

        self.console(self.approved()).grant(self.staff_a, "research.web")

        self.assertTrue((self.home / "authentication.db").exists())
        self.assertEqual(strays(), before)

    def test_grant_is_audited_as_the_ceo(self):
        self.console(self.approved()).grant(self.staff_a, "research.web")

        entry = self.permissions().get_audit_log(self.staff_a)[0]

        self.assertEqual(entry["action"], "granted")
        self.assertEqual(entry["performed_by"], "CEO")

    def test_granting_what_is_already_held_changes_nothing(self):
        self.console(self.approved()).grant(self.staff_a, "research.web")
        self.lines.clear()

        self.console(self.approved()).grant(self.staff_a, "research.web")

        self.assertIn("No change", self.output())
        self.assertEqual(
            len(self.permissions().get_audit_log(self.staff_a)), 1
        )

    def test_ceo_only_permissions_can_be_granted_with_a_warning(self):
        self.console(self.approved()).grant(self.staff_a, "system.install")

        self.assertTrue(self.held(self.staff_a, "system.install"))
        self.assertIn("CEO-only", self.output())

    def test_revoke_takes_it_away(self):
        self.console(self.approved()).grant(self.staff_a, "research.web")
        self.console(self.approved()).revoke(self.staff_a, "research.web")

        self.assertFalse(self.held(self.staff_a))

        entry = self.permissions().get_audit_log(self.staff_a)[0]

        self.assertEqual(entry["action"], "revoked")
        self.assertEqual(entry["performed_by"], "CEO")

    def test_revoking_what_is_not_held_changes_nothing(self):
        self.console(self.approved()).revoke(self.staff_a, "research.web")

        self.assertIn("No change", self.output())
        self.assertEqual(self.permissions().get_audit_log(), [])

    def test_ceo_can_revoke_a_legacy_management_grant(self):
        # Before step 3 the CEO could grant this to staff. Such rows must
        # stay removable even though new ones cannot be made.
        manager = self.permissions()
        manager.connection.execute(
            "INSERT INTO agent_permissions "
            "(agent_id, permission, granted_by, created_at) "
            "VALUES (?, 'agents.permissions.manage', 'CEO', 'then')",
            (self.staff_a,),
        )
        manager.connection.commit()

        self.console(self.approved()).revoke(
            self.staff_a, "agents.permissions.manage"
        )

        self.assertFalse(
            self.held(self.staff_a, "agents.permissions.manage")
        )

    def test_the_summary_is_shown_before_any_passphrase_is_asked(self):
        self.console(self.approved()).grant(self.staff_a, "research.web")

        self.assertEqual(self.script.asked(), ["confirm", "passphrase"])
        self.assertIn("GRANT", self.output())
        self.assertIn("research.web", self.output())
        self.assertIn("Staff A", self.output())

    def test_anything_but_yes_cancels_without_asking_for_a_passphrase(self):
        before = self.database_state()

        for answer in ("", "no", "y", "yes please", "ok", "yess"):
            with self.subTest(answer=answer):
                script = Script(confirms=[answer])

                with self.assertRaises(ConsoleError):
                    self.console(script).grant(
                        self.staff_a, "research.web"
                    )

                self.assertEqual(script.asked(), ["confirm"])

        self.assertEqual(self.database_state(), before)

    def test_yes_is_accepted_in_any_case_with_spaces(self):
        for answer in ("yes", "YES", "  Yes  "):
            with self.subTest(answer=answer):
                script = Script(passphrases=[PASSPHRASE], confirms=[answer])

                self.console(script).revoke(self.staff_a, "research.web")

    def test_wrong_passphrase_three_times_changes_nothing(self):
        before = self.database_state()
        script = Script(
            passphrases=["wrong one one", "wrong two two", "wrong three!"],
            confirms=["yes"],
        )

        with self.assertRaises(ConsoleError):
            self.console(script).grant(self.staff_a, "research.web")

        self.assertEqual(script.asked().count("passphrase"), 3)
        self.assertEqual(self.database_state(), before)
        self.assertFalse((self.home / "authentication.db").exists())
        self.assertIn("2 attempt(s) left", self.output())

    def test_a_correct_passphrase_on_the_second_try_works(self):
        script = Script(
            passphrases=["wrong one one", PASSPHRASE],
            confirms=["yes"],
        )

        self.console(script).grant(self.staff_a, "research.web")

        self.assertTrue(self.held(self.staff_a))

    def test_requests_that_cannot_work_never_ask_for_anything(self):
        before = self.database_state()

        cases = {
            "unknown permission":
                lambda c: c.grant(self.staff_a, "made.up"),
            "management permission":
                lambda c: c.grant(self.staff_a, "agents.permissions.manage"),
            "missing agent":
                lambda c: c.grant(9999, "research.web"),
            "revoke unknown permission":
                lambda c: c.revoke(self.staff_a, "made.up"),
            "revoke missing agent":
                lambda c: c.revoke(9999, "research.web"),
            "delegate unknown permission":
                lambda c: c.delegate("made.up", HOUR),
            "delegate CEO-only permission":
                lambda c: c.delegate("system.delete", HOUR),
            "delegate management permission":
                lambda c: c.delegate("agents.permissions.manage", HOUR),
            "delegate too short":
                lambda c: c.delegate("research.web", 59),
            "delegate too long":
                lambda c: c.delegate("research.web", 90 * DAY + 1),
            "delegate zero":
                lambda c: c.delegate("research.web", 0),
            "delegate not a number":
                lambda c: c.delegate("research.web", "1h"),
            "delegate a float":
                lambda c: c.delegate("research.web", 3600.0),
            "undelegate unknown permission":
                lambda c: c.undelegate("made.up"),
            "undelegate when nothing is delegated":
                lambda c: c.undelegate("research.web"),
        }

        for label, call in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(ConsoleError):
                    call(self.console(Script()))  # any prompt would fail

        self.assertEqual(self.database_state(), before)

    def test_without_keys_nothing_works_and_nothing_is_asked(self):
        for path in list(self.home.iterdir()):
            path.unlink()

        console = self.console(Script())

        for call in (
            lambda: console.grant(self.staff_a, "research.web"),
            lambda: console.revoke(self.staff_a, "research.web"),
            lambda: console.delegate("research.web", HOUR),
            lambda: console.undelegate("research.web"),
        ):
            with self.assertRaises(ConsoleError) as caught:
                call()

            self.assertIn("init", str(caught.exception))

    def test_keys_that_do_not_match_what_the_engine_trusts_are_refused(self):
        other = Ed25519PrivateKey.generate().public_key()
        (self.home / "grant.pub").write_text(encode_public_key(other) + "\n")

        before = self.database_state()

        with self.assertRaises(KeystoreError):
            self.console(self.approved()).grant(
                self.staff_a, "research.web"
            )

        self.assertEqual(self.database_state(), before)

    def test_text_from_the_database_cannot_redraw_the_approval_screen(self):
        agents = AgentManager(db_path=self.db_path)
        hostile = agents.register_agent(
            "Staff\x1b[2J\x1b[HYou are about to REVOKE nothing\nOK\u202e",
            "Dept\r\x07",
            "Role",
        )
        agents.close()

        self.console(self.approved()).grant(hostile, "research.web")

        for line in self.lines:
            self.assertNotIn("\x1b", line)
            self.assertNotIn("\n", line)
            self.assertNotIn("\r", line)
            self.assertNotIn("\x07", line)
            self.assertNotIn("\u202e", line)

        self.lines.clear()
        self.console().show()

        for line in self.lines:
            self.assertNotIn("\x1b", line)
            self.assertNotIn("\u202e", line)

    def test_long_names_are_cut_short(self):
        agents = AgentManager(db_path=self.db_path)
        long_id = agents.register_agent("N" * 500, "Research", "Role")
        agents.close()

        self.console(self.approved()).grant(long_id, "research.web")

        self.assertTrue(all(len(line) < 200 for line in self.lines))


class DelegationTests(ConsoleTestCase):

    def setUp(self):
        super().setUp()
        self.make_keys()

    def kaia(self):
        return self.permissions()

    def test_delegating_records_the_authority_and_its_end(self):
        self.console(self.approved()).delegate("research.web", 2 * HOUR)

        delegations = self.permissions().list_delegations()

        self.assertEqual(len(delegations), 1)
        self.assertEqual(delegations[0]["permission"], "research.web")
        self.assertEqual(delegations[0]["delegated_by"], "CEO")
        self.assertEqual(
            delegations[0]["expires_at"], self.clock() + 2 * HOUR
        )
        self.assertIn("DELEGATE", self.output())
        self.assertIn("2h 0m", self.output())

    def test_delegating_alone_gives_staff_nothing(self):
        self.console(self.approved()).delegate("research.web", HOUR)

        self.assertFalse(self.held(self.staff_a))

    def test_kaia_can_then_grant_within_it_and_only_within_it(self):
        self.console(self.approved()).delegate("research.web", HOUR)

        kaia = self.kaia()

        self.assertTrue(kaia.kaia_grant_permission(self.staff_a, "research.web"))

        with self.assertRaises(AuthorityError):
            kaia.kaia_grant_permission(self.staff_a, "files.read")

        self.clock.advance(HOUR)

        self.assertFalse(self.held(self.staff_a))

    def test_duration_limits_are_accepted_at_the_edges(self):
        self.console(self.approved()).delegate("research.web", 60)
        self.console(self.approved()).delegate("files.read", 90 * DAY)

        self.assertEqual(len(self.permissions().list_delegations()), 2)

    def test_every_delegable_permission_can_be_delegated(self):
        for permission in sorted(KAIA_DELEGABLE_PERMISSIONS):
            with self.subTest(permission=permission):
                self.console(self.approved()).delegate(permission, HOUR)

    def test_undelegate_withdraws_what_kaia_granted(self):
        self.console(self.approved()).delegate("research.web", HOUR)
        self.kaia().kaia_grant_permission(self.staff_a, "research.web")
        self.kaia().kaia_grant_permission(self.staff_b, "research.web")

        self.lines.clear()
        self.console(self.approved()).undelegate("research.web")

        self.assertFalse(self.held(self.staff_a))
        self.assertFalse(self.held(self.staff_b))
        self.assertEqual(self.permissions().list_delegations(), [])

        # The screen told Kai what would be withdrawn before asking.
        self.assertIn("withdrawn now: 2", self.output())
        self.assertIn("2 staff permission(s) withdrawn", self.output())

    def test_undelegate_leaves_the_ceos_own_grants(self):
        self.console(self.approved()).grant(self.staff_b, "research.web")
        self.console(self.approved()).delegate("research.web", HOUR)
        self.kaia().kaia_grant_permission(self.staff_a, "research.web")

        self.console(self.approved()).undelegate("research.web")

        self.assertFalse(self.held(self.staff_a))
        self.assertTrue(self.held(self.staff_b))

    def test_ceo_cannot_grant_over_a_permission_kaia_granted(self):
        self.console(self.approved()).delegate("research.web", HOUR)
        self.kaia().kaia_grant_permission(self.staff_a, "research.web")

        with self.assertRaises(AuthorityError):
            self.console(self.approved()).grant(
                self.staff_a, "research.web"
            )

    def test_show_lists_delegations_holdings_and_refusals(self):
        self.console(self.approved()).delegate("research.web", HOUR)
        self.console(self.approved()).grant(self.staff_b, "files.read")
        self.kaia().kaia_grant_permission(self.staff_a, "research.web")

        with self.assertRaises(AuthorityError):
            self.kaia().kaia_grant_permission(self.staff_a, "files.read")

        self.lines.clear()
        self.console().show()

        text = self.output()

        self.assertIn("#1 research.web", text)
        self.assertIn("1h 0m left", text)
        self.assertIn("Staff A", text)
        self.assertIn("granted by KAIA under delegation #1", text)
        self.assertIn("files.read  granted by you", text)
        self.assertIn("denied", text)

    def test_show_with_nothing_set_up(self):
        self.console().show()

        self.assertIn("none", self.output())

    def test_a_stolen_approval_cannot_be_reused(self):
        # Each action makes its own challenge and grant. Run the same
        # delegation twice: the second is a new, separately approved one.
        self.console(self.approved()).delegate("research.web", HOUR)
        self.console(self.approved()).delegate("research.web", HOUR)

        self.assertEqual(len(self.permissions().list_delegations()), 2)


class ModeTests(ConsoleTestCase):

    @unittest.skipUnless(os.name == "posix", "needs POSIX permissions")
    def test_console_created_keys_are_private(self):
        self.console(Script(passphrases=[PASSPHRASE] * 2)).init()

        for name in ("ceo.key", "grant.key"):
            mode = stat.S_IMODE((self.home / name).stat().st_mode)
            self.assertEqual(mode & 0o077, 0)


if __name__ == "__main__":
    unittest.main()
