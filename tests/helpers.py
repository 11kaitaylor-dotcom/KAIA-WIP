"""
Shared helpers for the KAIA test suite.

Every database used by a test lives in a temporary folder, so running the
tests never touches KAIA's real databases.
"""

import contextlib
import io
from contextlib import contextmanager
from functools import partial
from pathlib import Path
from unittest import mock

from agents.authentication import AuthenticationManager


class FakeClock:
    """A clock the test controls, so expiry can be tested without waiting."""

    def __init__(self, start=1000.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def sign_challenge(challenge, key):
    """Sign an authentication challenge with the given private key."""

    message = AuthenticationManager.encode_challenge(
        challenge["challenge_id"],
        challenge["principal"],
        challenge["action"],
        challenge["scope"],
        challenge["nonce"],
    )

    return key.sign(message)


def issue_grant(
    authentication,
    authority,
    ceo_key,
    agent_id,
    action,
    permission,
):
    """Authenticate as the CEO and obtain a signed authority grant."""

    scope = f"{permission}:agent_{agent_id}"

    challenge = authentication.create_challenge(
        "CEO",
        action,
        scope,
    )

    return authority.create_grant(
        challenge["challenge_id"],
        sign_challenge(challenge, ceo_key),
        action,
        agent_id,
        permission,
    )


@contextmanager
def quiet():
    """Hide anything printed inside the block (the engine is chatty)."""

    with contextlib.redirect_stdout(io.StringIO()):
        yield


@contextmanager
def isolated_engine_databases(folder):
    """
    Point the engine's memory, task and report stores at temporary files.

    KAIAEngine.start() creates these three stores with their default paths,
    which sit next to the source code. Without this, running the engine tests
    would write test data into KAIA's real databases.
    """

    from core.reports import ReportManager
    from core.tasks import TaskManager
    from memory.store import MemoryStore

    folder = Path(folder)

    with mock.patch.multiple(
        "core.engine",
        MemoryStore=partial(MemoryStore, db_path=folder / "memory.db"),
        TaskManager=partial(TaskManager, db_path=folder / "tasks.db"),
        ReportManager=partial(ReportManager, db_path=folder / "reports.db"),
    ):
        yield
