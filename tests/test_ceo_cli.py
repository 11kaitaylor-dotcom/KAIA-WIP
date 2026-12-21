import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ceo.__main__ import main
from ceo.console import (
    ConsoleError,
    clean,
    format_span,
    format_time,
    parse_duration,
)
from ceo.keystore import KeystoreError
from core.trust import TrustError

ROOT = Path(__file__).resolve().parents[1]


class RecordingConsole:
    """Stands in for the console and records what the command line did."""

    calls = []
    failure = None

    def __init__(self, home=None, agent_db_path=None):
        RecordingConsole.calls = []
        self.home = home
        self.agent_db_path = agent_db_path

    def _record(self, *call):
        RecordingConsole.calls.append(call)

        if RecordingConsole.failure is not None:
            raise RecordingConsole.failure

    def init(self):
        self._record("init")

    def status(self):
        self._record("status")

    def show(self):
        self._record("show")

    def permissions_catalogue(self):
        self._record("permissions")

    def grant(self, agent_id, permission):
        self._record("grant", agent_id, permission)

    def revoke(self, agent_id, permission):
        self._record("revoke", agent_id, permission)

    def delegate(self, permission, seconds):
        self._record("delegate", permission, seconds)

    def undelegate(self, permission):
        self._record("undelegate", permission)


class CommandLineTests(unittest.TestCase):

    def setUp(self):
        RecordingConsole.failure = None

    def run_main(self, *argv):
        errors = io.StringIO()

        with contextlib.redirect_stderr(errors):
            code = main(list(argv), console_factory=RecordingConsole)

        return code, errors.getvalue()

    def test_each_command_reaches_the_right_console_method(self):
        cases = {
            ("init",): ("init",),
            ("status",): ("status",),
            ("show",): ("show",),
            ("permissions",): ("permissions",),
            ("grant", "3", "research.web"): ("grant", 3, "research.web"),
            ("revoke", "3", "research.web"): ("revoke", 3, "research.web"),
            ("delegate", "research.web", "2h"):
                ("delegate", "research.web", 7200),
            ("delegate", "files.read", "7d"):
                ("delegate", "files.read", 604800),
            ("undelegate", "research.web"): ("undelegate", "research.web"),
        }

        for argv, expected in cases.items():
            with self.subTest(argv=argv):
                code, errors = self.run_main(*argv)

                self.assertEqual(code, 0)
                self.assertEqual(errors, "")
                self.assertEqual(RecordingConsole.calls, [expected])

    def test_home_and_agent_database_options_are_passed_on(self):
        seen = {}

        def factory(home=None, agent_db_path=None):
            seen["home"] = home
            seen["db"] = agent_db_path
            return RecordingConsole(home, agent_db_path)

        with contextlib.redirect_stderr(io.StringIO()):
            main(
                ["--home", "/x/h", "--agent-db", "/x/a.db", "status"],
                console_factory=factory,
            )

        self.assertEqual(seen, {"home": "/x/h", "db": "/x/a.db"})

    def test_plain_errors_print_one_line_and_exit_1(self):
        for failure in (
            ConsoleError("Cancelled."),
            KeystoreError("Wrong passphrase."),
            TrustError("Bad key."),
            PermissionError("Refused."),
            ValueError("Bad value."),
        ):
            with self.subTest(error=type(failure).__name__):
                RecordingConsole.failure = failure

                code, errors = self.run_main("status")

                self.assertEqual(code, 1)
                self.assertEqual(errors, f"Error: {failure}\n")

    def test_interrupt_and_end_of_input_cancel_with_130(self):
        for failure in (KeyboardInterrupt(), EOFError()):
            with self.subTest(error=type(failure).__name__):
                RecordingConsole.failure = failure

                code, errors = self.run_main("grant", "1", "research.web")

                self.assertEqual(code, 130)
                self.assertIn("Nothing was changed", errors)

    def test_unexpected_errors_are_not_hidden(self):
        RecordingConsole.failure = RuntimeError("a real bug")

        with self.assertRaises(RuntimeError):
            self.run_main("status")

    def test_bad_arguments_are_refused_before_the_console_runs(self):
        for argv in (
            [],
            ["unknown"],
            ["grant"],
            ["grant", "one", "research.web"],
            ["delegate", "research.web"],
            ["undelegate"],
        ):
            with self.subTest(argv=argv):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as caught:
                        main(argv, console_factory=RecordingConsole)

                self.assertEqual(caught.exception.code, 2)

    def test_a_bad_duration_is_an_error_not_a_crash(self):
        code, errors = self.run_main("delegate", "research.web", "soon")

        self.assertEqual(code, 1)
        self.assertIn("not a duration", errors)
        self.assertEqual(RecordingConsole.calls, [])


class DurationTests(unittest.TestCase):

    def test_valid_durations(self):
        for text, seconds in {
            "90": 90,
            "90s": 90,
            "30m": 1800,
            "2h": 7200,
            "7d": 604800,
            " 5m ": 300,
            "1 h": 3600,
        }.items():
            with self.subTest(text=text):
                self.assertEqual(parse_duration(text), seconds)

    def test_invalid_durations(self):
        for text in (
            "", "m", "-5m", "1.5h", "1w", "abc", "10 minutes",
            "5mm", "9999999999", None, "0x10",
        ):
            with self.subTest(text=text):
                with self.assertRaises(ConsoleError):
                    parse_duration(text)

    def test_spans_read_naturally(self):
        self.assertEqual(format_span(30), "30s")
        self.assertEqual(format_span(60), "1m")
        self.assertEqual(format_span(3600), "1h 0m")
        self.assertEqual(format_span(5400), "1h 30m")
        self.assertEqual(format_span(86400 * 90), "90d 0h")

    def test_times_are_utc(self):
        self.assertEqual(format_time(0), "1970-01-01 00:00 UTC")


class CleanTests(unittest.TestCase):

    def test_control_characters_are_replaced(self):
        self.assertEqual(clean("a\x1b[2Jb\nc\rd\te"), "a?[2Jb?c?d?e")
        self.assertEqual(clean("x\u202ey\u200bz"), "x?y?z")

    def test_plain_text_is_unchanged(self):
        self.assertEqual(clean("Research Specialist 7"), "Research Specialist 7")
        self.assertEqual(clean("Zoë – données"), "Zoë – données")

    def test_long_text_is_cut(self):
        self.assertEqual(len(clean("x" * 100)), 40)
        self.assertTrue(clean("x" * 100).endswith("…"))
        self.assertEqual(len(clean("x" * 100, limit=10)), 10)

    def test_non_text_is_converted(self):
        self.assertEqual(clean(42), "42")
        self.assertEqual(clean(None), "None")


class RealProcessTests(unittest.TestCase):
    """Run the console as a separate process, as Kai will on the phone."""

    def run_console(self, home, *argv, stdin=""):
        environment = dict(os.environ, KAIA_HOME=str(home))

        # A new session has no controlling terminal. Without it, getpass
        # would open the real terminal when the tests are run from one (as
        # on a phone) and wait for the keyboard instead of reading stdin.
        return subprocess.run(
            [sys.executable, "-m", "ceo", *argv],
            cwd=ROOT,
            input=stdin,
            capture_output=True,
            text=True,
            env=environment,
            timeout=120,
            start_new_session=True,
        )

    def test_init_then_status_in_a_separate_process(self):
        with tempfile.TemporaryDirectory() as temp:
            home = Path(temp) / "home"
            passphrase = "a long enough passphrase"

            result = self.run_console(
                home, "init", stdin=f"{passphrase}\n{passphrase}\n"
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Keys created", result.stdout)
            self.assertTrue((home / "grant.pub").exists())

            status = self.run_console(home, "status")

            self.assertEqual(status.returncode, 0, status.stderr)
            self.assertIn("ready, fingerprint", status.stdout)

    def test_status_with_nothing_set_up_says_what_to_do(self):
        with tempfile.TemporaryDirectory() as temp:
            result = self.run_console(Path(temp) / "none", "status")

            self.assertEqual(result.returncode, 0)
            self.assertIn("python3 -m ceo init", result.stdout)

    def test_an_error_exits_1_with_a_plain_message(self):
        with tempfile.TemporaryDirectory() as temp:
            result = self.run_console(
                Path(temp) / "none", "grant", "1", "research.web"
            )

            self.assertEqual(result.returncode, 1)
            self.assertIn("Error:", result.stderr)
            self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
