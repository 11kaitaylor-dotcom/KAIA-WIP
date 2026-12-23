"""
Shared helpers for the KAIA test suite.

Every database used by a test lives in a temporary folder, so running the
tests never touches KAIA's real databases.
"""

import base64
import contextlib
import io
import secrets
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from contextlib import contextmanager
from functools import partial
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from agents.authentication import AuthenticationManager
from agents.authority_manager import AuthorityManager
from agents.manager import AgentManager
from agents.permission_manager import PermissionManager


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


def issue_delegation_grant(
    authentication,
    authority,
    ceo_key,
    action,
    permission,
    duration=None,
):
    """Authenticate as the CEO and obtain a signed delegation grant."""

    if action == "delegate_permission":
        scope = f"{permission}:kaia:ttl_{duration}"
    else:
        scope = f"{permission}:kaia"

    challenge = authentication.create_challenge(
        "CEO",
        action,
        scope,
    )

    return authority.create_delegation_grant(
        challenge["challenge_id"],
        sign_challenge(challenge, ceo_key),
        action,
        permission,
        duration,
    )


class AuthorityTestCase(unittest.TestCase):
    """
    A CEO key, an authority, a permission manager on a fake clock and
    three staff agents, all in a temporary folder.
    """

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        self.db_path = Path(temp.name) / "kaia.db"
        self.clock = FakeClock()

        self.ceo_key = Ed25519PrivateKey.generate()
        self.grant_key = Ed25519PrivateKey.generate()

        self.agents = AgentManager(db_path=self.db_path)
        self.addCleanup(self.agents.close)

        self.authentication = AuthenticationManager(
            self.ceo_key.public_key(),
            db_path=Path(temp.name) / "authentication.db",
        )
        self.addCleanup(self.authentication.close)

        self.authority = AuthorityManager(
            self.authentication,
            self.grant_key,
        )

        self.permissions = PermissionManager(
            db_path=self.db_path,
            grant_public_key=self.authority.public_key,
            clock=self.clock,
        )
        self.addCleanup(self.permissions.close)

        self.staff_a = self.agents.register_agent(
            "Staff A", "Research", "Research Specialist"
        )
        self.staff_b = self.agents.register_agent(
            "Staff B", "Research", "Research Specialist"
        )
        self.staff_c = self.agents.register_agent(
            "Staff C", "Research", "Research Specialist"
        )

    def delegation_grant(self, action, permission, duration=None):
        return issue_delegation_grant(
            self.authentication,
            self.authority,
            self.ceo_key,
            action,
            permission,
            duration,
        )

    def delegate(self, permission="research.web", duration=3600):
        """CEO delegates a permission to KAIA. Returns the delegation ID."""

        return self.permissions.delegate_permission(
            permission,
            self.delegation_grant(
                "delegate_permission", permission, duration
            ),
        )

    def withdraw_delegation(self, permission="research.web"):
        """CEO takes the delegation back. Returns the result counts."""

        return self.permissions.revoke_delegation(
            permission,
            self.delegation_grant("revoke_delegation", permission),
        )

    def ceo_grants(self, agent_id, permission):
        """CEO grants a permission to one agent directly."""

        return self.permissions.grant_permission(
            agent_id,
            permission,
            issue_grant(
                self.authentication,
                self.authority,
                self.ceo_key,
                agent_id,
                "grant_permission",
                permission,
            ),
        )

    def ceo_revokes(self, agent_id, permission):
        """CEO revokes a permission from one agent directly."""

        return self.permissions.revoke_permission(
            agent_id,
            permission,
            issue_grant(
                self.authentication,
                self.authority,
                self.ceo_key,
                agent_id,
                "revoke_permission",
                permission,
            ),
        )

    def forge_delegation_grant(self, signing_key=None, **fields):
        """
        Sign an arbitrary delegation payload.

        By default it is signed with the real grant key, to show that the
        permission manager checks the contents itself and does not trust
        everything the authority could sign.
        """

        issued_at = int(time.time())

        payload = {
            "grant_id": secrets.token_urlsafe(16),
            "principal": "CEO",
            "issued_at": issued_at,
            "expires_at": issued_at + 120,
            "action": "delegate_permission",
            "target": "KAIA",
            "permission": "research.web",
            "duration": 3600,
        }
        payload.update(fields)

        signature = (signing_key or self.grant_key).sign(
            AuthorityManager._encode_payload(payload)
        )

        return {
            "payload": payload,
            "signature": base64.b64encode(signature).decode("ascii"),
        }

    def delegation_actions(self):
        """Delegation audit actions, oldest first."""

        return [
            entry["action"]
            for entry in reversed(self.permissions.get_delegation_audit())
        ]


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


class FrozenUtc:
    """
    Control the "now" that one KAIA module reads from datetime.now().

    The memory, task, report and agent modules stamp rows with the current
    UTC time and have no clock parameter. This replaces the module's
    datetime with one that returns a time the test sets, so timestamps can be
    checked exactly and a test can move time forward between two calls.

        with FrozenUtc("core.tasks", 2026, 1, 2, 3, 4, 5) as clock:
            ...
            clock.set(2026, 1, 2, 4, 0, 0)
    """

    def __init__(self, module_name, *start):
        self.module_name = module_name
        self.moment = datetime(*start, tzinfo=timezone.utc)
        self._patch = None

    def set(self, *moment):
        self.moment = datetime(*moment, tzinfo=timezone.utc)

    def __enter__(self):
        owner = self

        class _Frozen(datetime):
            @classmethod
            def now(cls, tz=None):
                if tz is not None:
                    return owner.moment.astimezone(tz)

                # Like the real datetime.now(): no time zone given means a
                # plain local time with no zone attached. The pretend local
                # zone is five hours ahead of UTC, so code that forgets to
                # ask for UTC produces a visibly wrong timestamp.
                local = owner.moment.astimezone(
                    timezone(timedelta(hours=5))
                )
                return local.replace(tzinfo=None)

        self._patch = mock.patch(f"{self.module_name}.datetime", _Frozen)
        self._patch.start()
        return self

    def __exit__(self, *exc_info):
        self._patch.stop()
        return False
