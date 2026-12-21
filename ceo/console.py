"""
KAIA CEO Console

The one place the CEO's private keys are opened. It runs as its own
process, started by Kai, so KAIA and her agents never hold a private key.

Every change follows the same steps:

  1. Check the request, so a doomed one never asks for a passphrase.
  2. Show exactly what will happen and wait for a typed "yes".
  3. Ask for the passphrase and open the keys.
  4. Authenticate as the CEO, obtain a signed grant for that one action,
     and apply it. The grant is single use and expires in two minutes.

A request that fails or is declined changes nothing.
"""

import getpass
import re
import time
from datetime import datetime, timezone
from pathlib import Path

from agents.authentication import AuthenticationManager
from agents.authority_manager import AuthorityManager
from agents.manager import AgentManager
from agents.permission_manager import PermissionManager
from agents.permissions import (
    CEO_ONLY_PERMISSIONS,
    KAIA_DELEGABLE_PERMISSIONS,
    KAIA_MANAGEMENT_PERMISSIONS,
    PERMISSION_CATALOG,
)
from ceo import keystore
from ceo.keystore import KeystoreError, WrongPassphraseError
from core.trust import TrustError, fingerprint, kaia_home

MAX_PASSPHRASE_ATTEMPTS = 3

DURATION_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


class ConsoleError(Exception):
    """A problem to tell the CEO about plainly. Nothing was changed."""


def clean(value, limit=40):
    """
    Make text from the database safe to put on the approval screen.

    Agent names are set by whoever registers the agent, which may be
    driven by a model. Control characters could redraw the screen and
    make a request look like a different one, so they are replaced.
    """

    text = "".join(
        character if character.isprintable() else "?"
        for character in str(value)
    )

    if len(text) > limit:
        text = text[:limit - 1] + "…"

    return text


def parse_duration(text):
    """Read 90, 90s, 30m, 2h or 7d as a number of seconds."""

    match = re.fullmatch(r"\s*(\d{1,9})\s*([smhd]?)\s*", str(text))

    if not match:
        raise ConsoleError(
            f"'{clean(text)}' is not a duration. "
            "Use a number with s, m, h or d, such as 30m, 12h or 7d."
        )

    return int(match.group(1)) * DURATION_UNITS[match.group(2) or "s"]


def format_span(seconds):
    """Show a number of seconds the way a person would say it."""

    seconds = int(seconds)

    if seconds >= 86400:
        days, rest = divmod(seconds, 86400)
        return f"{days}d {rest // 3600}h"

    if seconds >= 3600:
        hours, rest = divmod(seconds, 3600)
        return f"{hours}h {rest // 60}m"

    if seconds >= 60:
        return f"{seconds // 60}m"

    return f"{seconds}s"


def format_time(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime(
        "%Y-%m-%d %H:%M UTC"
    )


class Console:
    """The CEO's signing console."""

    def __init__(
        self,
        home=None,
        agent_db_path=None,
        ask_passphrase=getpass.getpass,
        ask_confirm=input,
        out=print,
        kdf=None,
        clock=time.time,
    ):
        self.home = Path(home) if home is not None else kaia_home()
        self.agent_db_path = agent_db_path
        self.ask_passphrase = ask_passphrase
        self.ask_confirm = ask_confirm
        self.out = out
        self.kdf = kdf
        self.clock = clock

    # Setting up

    def init(self):
        """Create the CEO and grant keys."""

        present = keystore.keys_present(self.home)

        if any(
            exists
            for pair in present.values()
            for exists in pair.values()
        ):
            raise ConsoleError(
                f"Keys already exist in {self.home}. Nothing was changed."
            )

        self.out(f"Creating your CEO keys in {self.home}")
        self.out("Your passphrase protects them. There is no recovery:")
        self.out("if you forget it, you start again with new keys.")

        first = self.ask_passphrase("Choose a passphrase: ")
        keystore.check_new_passphrase(first)

        if self.ask_passphrase("Type it again: ") != first:
            raise ConsoleError(
                "The passphrases did not match. Nothing was created."
            )

        public_keys = keystore.create_keys(self.home, first, self.kdf)

        self.out("Keys created.")
        self.out(f"  CEO key fingerprint:   {fingerprint(public_keys['ceo'])}")
        self.out(
            f"  Grant key fingerprint: {fingerprint(public_keys['grant'])}"
        )
        self.out("The engine trusts grant.pub from this folder.")
        self.out("Keep a note of the fingerprints to check them later.")

    def status(self):
        """Show which keys exist. Needs no passphrase."""

        self.out(f"KAIA home: {self.home}")

        try:
            details = keystore.describe_keys(self.home)
        except TrustError as exc:
            raise ConsoleError(f"A public key file is damaged: {exc}")

        ready = True

        for label, name in (("CEO key", "ceo"), ("Grant key", "grant")):
            entry = details[name]

            if not entry["present"]:
                ready = False
                self.out(f"  {label}: not set up")
                continue

            line = f"  {label}: ready, fingerprint {fingerprint(entry['public_key'])}"

            if entry.get("private_mode_ok") is False:
                line += "  WARNING: key file is readable by others"

            self.out(line)

        if not ready:
            self.out("Run: python3 -m ceo init")

    def permissions_catalogue(self):
        """List every permission and who may hand it out."""

        self.out("KAIA can be given authority to grant (you delegate):")

        for permission in sorted(KAIA_DELEGABLE_PERMISSIONS):
            self.out(f"  {permission}")

        self.out("Only you can grant (KAIA never can):")

        for permission in sorted(CEO_ONLY_PERMISSIONS):
            self.out(f"  {permission}")

        self.out("Reserved for KAIA, never granted to staff:")

        for permission in sorted(KAIA_MANAGEMENT_PERMISSIONS):
            self.out(f"  {permission}")

    # Reading

    def show(self):
        """Show delegations and what each agent holds. Needs no passphrase."""

        agents = AgentManager(db_path=self.agent_db_path)
        permissions = PermissionManager(
            db_path=self.agent_db_path,
            clock=self.clock,
        )

        try:
            delegations = permissions.list_delegations()
            audit = permissions.get_delegation_audit()[:5]
            roster = agents.list_agents()

            self.out("Authority delegated to KAIA:")

            if not delegations:
                self.out("  none")

            for delegation in delegations:
                left = delegation["expires_at"] - self.clock()

                self.out(
                    f"  #{delegation['id']} {delegation['permission']} "
                    f"until {format_time(delegation['expires_at'])} "
                    f"({format_span(left)} left)"
                )

            self.out("Agents:")

            if not roster:
                self.out("  none")

            for agent in roster:
                self.out(
                    f"  {agent['id']} {clean(agent['name'])} "
                    f"({clean(agent['department'])}) "
                    f"[{clean(agent['status'])}]"
                )

                for held in permissions.list_permissions(agent["id"]):
                    if held["delegation_id"] is None:
                        source = "granted by you"
                    else:
                        source = (
                            f"granted by KAIA under delegation "
                            f"#{held['delegation_id']}, until "
                            f"{format_time(held['expires_at'])}"
                        )

                    self.out(f"      {held['permission']}  {source}")

            if audit:
                self.out("Recent delegation activity:")

            for entry in audit:
                self.out(
                    f"  {clean(entry['created_at'], 25)}  "
                    f"{clean(entry['action'])}  "
                    f"{clean(entry['permission'])}  "
                    f"{clean(entry['performed_by'])}  "
                    f"{clean(entry['detail'], 70)}"
                )

        finally:
            permissions.close()
            agents.close()

    # Changing permissions

    def grant(self, agent_id, permission):
        """Grant one permission to one agent."""

        self._require_keys()
        self._check_permission_name(permission)

        if permission in KAIA_MANAGEMENT_PERMISSIONS:
            raise ConsoleError(
                f"{permission} is reserved for KAIA and cannot be "
                "granted to staff."
            )

        agent = self._find_agent(agent_id)

        summary = [
            "You are about to GRANT a permission.",
            f"  Permission: {permission}",
            f"  Agent:      {self._describe_agent(agent)}",
            "  Lasts until you revoke it.",
        ]

        if permission in CEO_ONLY_PERMISSIONS:
            summary.append(
                "  This is a CEO-only permission. KAIA could never give it "
                "out herself."
            )

        def perform(authentication, authority, permissions, ceo_key):
            challenge_id, signature = self._sign(
                authentication,
                ceo_key,
                "grant_permission",
                f"{permission}:agent_{agent_id}",
            )

            grant = authority.create_grant(
                challenge_id,
                signature,
                "grant_permission",
                agent_id,
                permission,
            )

            return permissions.grant_permission(
                agent_id, permission, grant
            )

        changed = self._authorised(summary, perform)

        if changed:
            self.out(f"Done. {permission} granted to agent {agent_id}.")
        else:
            self.out(
                f"No change. Agent {agent_id} already has {permission}."
            )

    def revoke(self, agent_id, permission):
        """Take one permission away from one agent."""

        self._require_keys()
        self._check_permission_name(permission)

        agent = self._find_agent(agent_id)

        summary = [
            "You are about to REVOKE a permission.",
            f"  Permission: {permission}",
            f"  Agent:      {self._describe_agent(agent)}",
            "  This applies whether you or KAIA granted it.",
        ]

        def perform(authentication, authority, permissions, ceo_key):
            challenge_id, signature = self._sign(
                authentication,
                ceo_key,
                "revoke_permission",
                f"{permission}:agent_{agent_id}",
            )

            grant = authority.create_grant(
                challenge_id,
                signature,
                "revoke_permission",
                agent_id,
                permission,
            )

            return permissions.revoke_permission(
                agent_id, permission, grant
            )

        changed = self._authorised(summary, perform)

        if changed:
            self.out(f"Done. {permission} revoked from agent {agent_id}.")
        else:
            self.out(f"No change. Agent {agent_id} did not have {permission}.")

    # Delegating to KAIA

    def delegate(self, permission, seconds):
        """Let KAIA grant one permission to staff for a limited time."""

        self._require_keys()
        self._check_permission_name(permission)

        if permission not in KAIA_DELEGABLE_PERMISSIONS:
            raise ConsoleError(
                f"{permission} cannot be delegated to KAIA. "
                "Only you can grant it."
            )

        if (
            type(seconds) is not int
            or not AuthorityManager.MIN_DELEGATION_SECONDS
            <= seconds
            <= AuthorityManager.MAX_DELEGATION_SECONDS
        ):
            raise ConsoleError(
                "Choose a duration from "
                f"{format_span(AuthorityManager.MIN_DELEGATION_SECONDS)} to "
                f"{format_span(AuthorityManager.MAX_DELEGATION_SECONDS)}."
            )

        summary = [
            "You are about to DELEGATE authority to KAIA.",
            f"  Permission: {permission}",
            f"  For:        {format_span(seconds)} "
            f"(until {format_time(self.clock() + seconds)})",
            "  KAIA may grant only this permission, only to staff, only "
            "until then.",
            "  What she grants ends with the delegation, or when you run "
            "undelegate.",
        ]

        def perform(authentication, authority, permissions, ceo_key):
            challenge_id, signature = self._sign(
                authentication,
                ceo_key,
                "delegate_permission",
                f"{permission}:kaia:ttl_{seconds}",
            )

            grant = authority.create_delegation_grant(
                challenge_id,
                signature,
                "delegate_permission",
                permission,
                seconds,
            )

            return permissions.delegate_permission(permission, grant)

        delegation_id = self._authorised(summary, perform)

        self.out(
            f"Done. Delegation #{delegation_id}: KAIA may grant "
            f"{permission} for {format_span(seconds)}."
        )

    def undelegate(self, permission):
        """Take a delegation back, withdrawing what KAIA granted under it."""

        self._require_keys()
        self._check_permission_name(permission)

        active, dependants = self._active_delegation_summary(permission)

        if not active:
            raise ConsoleError(
                f"KAIA has no active delegation for {permission}. "
                "Nothing to do."
            )

        summary = [
            "You are about to TAKE BACK authority from KAIA.",
            f"  Permission: {permission}",
            f"  Delegations ending: {len(active)}",
            f"  Staff permissions KAIA granted under it, withdrawn now: "
            f"{dependants}",
            "  Permissions you granted yourself are not touched.",
        ]

        def perform(authentication, authority, permissions, ceo_key):
            challenge_id, signature = self._sign(
                authentication,
                ceo_key,
                "revoke_delegation",
                f"{permission}:kaia",
            )

            grant = authority.create_delegation_grant(
                challenge_id,
                signature,
                "revoke_delegation",
                permission,
            )

            return permissions.revoke_delegation(permission, grant)

        result = self._authorised(summary, perform)

        self.out(
            f"Done. {result['delegations_revoked']} delegation(s) ended, "
            f"{result['permissions_withdrawn']} staff permission(s) "
            "withdrawn."
        )

    # Shared steps

    def _require_keys(self):
        present = keystore.keys_present(self.home)

        if not all(
            exists
            for pair in present.values()
            for exists in pair.values()
        ):
            raise ConsoleError(
                "Your CEO keys are not set up. Run: python3 -m ceo init"
            )

    @staticmethod
    def _check_permission_name(permission):
        if permission not in PERMISSION_CATALOG:
            raise ConsoleError(
                f"'{clean(permission)}' is not a permission. "
                "Run: python3 -m ceo permissions"
            )

    def _find_agent(self, agent_id):
        agents = AgentManager(db_path=self.agent_db_path)

        try:
            agent = agents.get_agent(agent_id)
        finally:
            agents.close()

        if agent is None:
            raise ConsoleError(f"There is no agent with ID {agent_id}.")

        return agent

    @staticmethod
    def _describe_agent(agent):
        return (
            f"{agent['id']}  {clean(agent['name'])} "
            f"({clean(agent['department'])}) [{clean(agent['status'])}]"
        )

    def _active_delegation_summary(self, permission):
        agents = AgentManager(db_path=self.agent_db_path)
        permissions = PermissionManager(
            db_path=self.agent_db_path,
            clock=self.clock,
        )

        try:
            active = [
                delegation
                for delegation in permissions.list_delegations()
                if delegation["permission"] == permission
            ]
            ids = {delegation["id"] for delegation in active}

            dependants = sum(
                1
                for agent in agents.list_agents()
                for held in permissions.list_permissions(agent["id"])
                if held["delegation_id"] in ids
            )
        finally:
            permissions.close()
            agents.close()

        return active, dependants

    def _authorised(self, summary, perform):
        """Show the request, get approval, unlock, sign, apply."""

        for line in summary:
            self.out(line)

        answer = self.ask_confirm("Type yes to approve: ")

        if str(answer).strip().lower() != "yes":
            raise ConsoleError("Cancelled. Nothing was changed.")

        ceo_key, grant_key = self._unlock()

        # Opening the agent store first makes sure its tables exist.
        AgentManager(db_path=self.agent_db_path).close()

        authentication = AuthenticationManager(
            ceo_key.public_key(),
            db_path=self.home / "authentication.db",
        )

        try:
            authority = AuthorityManager(authentication, grant_key)

            permissions = PermissionManager(
                db_path=self.agent_db_path,
                grant_public_key=authority.public_key,
                clock=self.clock,
            )

            try:
                return perform(
                    authentication, authority, permissions, ceo_key
                )
            finally:
                permissions.close()

        finally:
            authentication.close()

    def _unlock(self):
        for attempt in range(MAX_PASSPHRASE_ATTEMPTS):
            passphrase = self.ask_passphrase("CEO passphrase: ")

            try:
                return keystore.load_keys(self.home, passphrase)

            except WrongPassphraseError:
                left = MAX_PASSPHRASE_ATTEMPTS - attempt - 1

                if left:
                    self.out(f"Wrong passphrase. {left} attempt(s) left.")

        raise ConsoleError(
            "Too many wrong passphrases. Nothing was changed."
        )

    @staticmethod
    def _sign(authentication, ceo_key, action, scope):
        """Sign a fresh challenge as the CEO."""

        challenge = authentication.create_challenge("CEO", action, scope)

        message = AuthenticationManager.encode_challenge(
            challenge["challenge_id"],
            challenge["principal"],
            challenge["action"],
            challenge["scope"],
            challenge["nonce"],
        )

        return challenge["challenge_id"], ceo_key.sign(message)
