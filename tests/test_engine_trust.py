import ast
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ceo import keystore
from core import engine as engine_module
from core.engine import KAIAEngine, build_engine
from core.trust import TrustError, encode_public_key
from tests.helpers import isolated_engine_databases, quiet

FAST = {"n": 1024, "r": 8, "p": 1}
PASSPHRASE = "correct horse battery staple"


class EngineTrustTests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name)
        self.home = self.temp / "home"

    def test_engine_trusts_the_grant_key_the_console_made(self):
        public_keys = keystore.create_keys(self.home, PASSPHRASE, FAST)

        kaia = build_engine(self.home)

        self.assertEqual(
            encode_public_key(kaia.grant_public_key),
            encode_public_key(public_keys["grant"]),
        )

    def test_nothing_the_engine_runs_can_import_the_key_store(self):
        # The private keys are opened only by the CEO console. If engine,
        # agent, tool or memory code could import it, that boundary is gone.
        root = Path(__file__).resolve().parents[1]
        checked = 0

        for folder in ("core", "agents", "tools", "memory"):
            for path in sorted((root / folder).glob("*.py")):
                tree = ast.parse(path.read_text(), filename=str(path))
                checked += 1

                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        names = [alias.name for alias in node.names]
                    elif isinstance(node, ast.ImportFrom):
                        names = [node.module or ""]
                    else:
                        continue

                    for name in names:
                        self.assertNotEqual(
                            name.split(".")[0],
                            "ceo",
                            f"{path.name} imports {name}",
                        )

        self.assertGreater(checked, 10)

    def test_with_no_keys_the_engine_still_builds_but_trusts_nothing(self):
        self.assertIsNone(build_engine(self.home).grant_public_key)

    def test_a_damaged_key_file_stops_the_engine_building(self):
        self.home.mkdir()
        (self.home / "grant.pub").write_text("garbage")

        with self.assertRaises(TrustError):
            build_engine(self.home)

    def test_the_home_folder_comes_from_the_environment(self):
        keystore.create_keys(self.home, PASSPHRASE, FAST)

        with mock.patch.dict("os.environ", {"KAIA_HOME": str(self.home)}):
            self.assertIsNotNone(build_engine().grant_public_key)

    def test_a_running_engine_without_a_key_refuses_every_grant(self):
        with isolated_engine_databases(self.temp):
            kaia = KAIAEngine(
                agent_db_path=self.temp / "agents.db",
                tool_audit_db_path=self.temp / "audit.db",
            )

            with quiet():
                kaia.start()

            try:
                agent_id = kaia.agents.register_agent(
                    "Staff", "Research", "Specialist"
                )

                with self.assertRaises(PermissionError):
                    kaia.permissions.grant_permission(
                        agent_id, "research.web", {}
                    )

                with self.assertRaises(PermissionError):
                    kaia.delegate_permission_to_kaia("research.web", {})
            finally:
                with quiet():
                    kaia.stop()

    def test_main_builds_the_engine_through_build_engine(self):
        built = []

        class Stub:
            running = False
            grant_public_key = None

            def start(self):
                built.append("started")

            def get_status(self):
                return {}

        with mock.patch.object(
            engine_module, "build_engine", lambda: Stub()
        ):
            with quiet():
                engine_module.main()

        self.assertEqual(built, ["started"])


if __name__ == "__main__":
    unittest.main()
