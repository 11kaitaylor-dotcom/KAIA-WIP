import sqlite3
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from agents.authority_manager import AuthorityError
from agents.permission_manager import PermissionManager
from tests.helpers import AuthorityTestCase

PERMISSION = "research.web"
OTHER = "files.read"
HOUR = 3600


class DelegationTests(AuthorityTestCase):
    """CEO delegates one permission to KAIA, who then grants it to staff."""

    def kaia_grant(self, agent_id=None, permission=PERMISSION):
        return self.permissions.kaia_grant_permission(
            agent_id or self.staff_a, permission
        )

    def kaia_revoke(self, agent_id=None, permission=PERMISSION):
        return self.permissions.kaia_revoke_permission(
            agent_id or self.staff_a, permission
        )

    def held(self, agent_id, permission=PERMISSION):
        return self.permissions.check_permission(agent_id, permission)

    def denials(self):
        return [
            entry
            for entry in self.permissions.get_delegation_audit()
            if entry["action"] == "denied"
        ]

    # Delegating

    def test_delegation_is_recorded_with_its_expiry(self):
        delegation_id = self.delegate(PERMISSION, HOUR)

        delegations = self.permissions.list_delegations()

        self.assertEqual(len(delegations), 1)
        self.assertEqual(delegations[0]["id"], delegation_id)
        self.assertEqual(delegations[0]["permission"], PERMISSION)
        self.assertEqual(delegations[0]["delegated_by"], "CEO")
        self.assertEqual(
            delegations[0]["expires_at"], self.clock() + HOUR
        )
        self.assertIsNone(delegations[0]["revoked_at"])
        self.assertEqual(self.delegation_actions(), ["delegated"])

    def test_delegating_alone_gives_staff_nothing(self):
        self.delegate()

        self.assertFalse(self.held(self.staff_a))
        self.assertEqual(
            self.permissions.list_permissions(self.staff_a), []
        )

    def test_delegation_grant_cannot_be_used_twice(self):
        grant = self.delegation_grant(
            "delegate_permission", PERMISSION, HOUR
        )

        self.permissions.delegate_permission(PERMISSION, grant)

        with self.assertRaises(AuthorityError):
            self.permissions.delegate_permission(PERMISSION, grant)

        self.assertEqual(len(self.permissions.list_delegations()), 1)

    def test_grant_for_one_permission_cannot_delegate_another(self):
        grant = self.delegation_grant(
            "delegate_permission", PERMISSION, HOUR
        )

        with self.assertRaises(AuthorityError):
            self.permissions.delegate_permission(OTHER, grant)

        self.assertEqual(self.permissions.list_delegations(), [])

    def test_revocation_grant_cannot_delegate(self):
        grant = self.delegation_grant("revoke_delegation", PERMISSION)

        with self.assertRaises(AuthorityError):
            self.permissions.delegate_permission(PERMISSION, grant)

        self.assertEqual(self.permissions.list_delegations(), [])

    def test_delegation_grant_cannot_revoke(self):
        self.delegate()

        grant = self.delegation_grant(
            "delegate_permission", PERMISSION, HOUR
        )

        with self.assertRaises(AuthorityError):
            self.permissions.revoke_delegation(PERMISSION, grant)

        self.assertEqual(len(self.permissions.list_delegations()), 1)

    def test_staff_permission_grant_cannot_delegate(self):
        from tests.helpers import issue_grant

        grant = issue_grant(
            self.authentication,
            self.authority,
            self.ceo_key,
            self.staff_a,
            "grant_permission",
            PERMISSION,
        )

        with self.assertRaises(AuthorityError):
            self.permissions.delegate_permission(PERMISSION, grant)

    def test_ceo_only_permission_cannot_be_delegated_even_if_signed(self):
        # The authority would refuse to issue this, so it is forged with the
        # grant key itself to show that the permission manager refuses too.
        grant = self.forge_delegation_grant(permission="system.delete")

        with self.assertRaises(AuthorityError):
            self.permissions.delegate_permission("system.delete", grant)

        self.assertEqual(self.permissions.list_delegations(), [])

    def test_management_permission_cannot_be_delegated_even_if_signed(self):
        grant = self.forge_delegation_grant(
            permission="agents.permissions.manage"
        )

        with self.assertRaises(AuthorityError):
            self.permissions.delegate_permission(
                "agents.permissions.manage", grant
            )

    def test_signed_delegation_outside_the_time_limits_is_refused(self):
        for bad in (0, 59, 90 * 24 * HOUR + 1):
            with self.subTest(duration=bad):
                grant = self.forge_delegation_grant(duration=bad)

                with self.assertRaises(AuthorityError):
                    self.permissions.delegate_permission(PERMISSION, grant)

        self.assertEqual(self.permissions.list_delegations(), [])

    def test_grant_signed_for_another_action_cannot_delegate(self):
        for action in ("revoke_delegation", "grant_permission"):
            with self.subTest(action=action):
                grant = self.forge_delegation_grant(
                    action=action, duration=3600
                )

                with self.assertRaises(AuthorityError):
                    self.permissions.delegate_permission(PERMISSION, grant)

        self.assertEqual(self.permissions.list_delegations(), [])

    def test_forged_delegation_is_refused(self):
        grant = self.forge_delegation_grant(
            signing_key=Ed25519PrivateKey.generate()
        )

        with self.assertRaises(AuthorityError):
            self.permissions.delegate_permission(PERMISSION, grant)

        self.assertEqual(self.permissions.list_delegations(), [])

    def test_delegation_aimed_at_someone_else_is_refused(self):
        grant = self.forge_delegation_grant(target="STAFF")

        with self.assertRaises(AuthorityError):
            self.permissions.delegate_permission(PERMISSION, grant)

    def test_unknown_permission_is_a_value_error(self):
        with self.assertRaises(ValueError):
            self.permissions.delegate_permission("made.up", {})

        with self.assertRaises(ValueError):
            self.permissions.delegate_permission(["research.web"], {})

    def test_delegation_needs_a_trusted_public_key(self):
        untrusted = PermissionManager(
            db_path=self.db_path, clock=self.clock
        )
        self.addCleanup(untrusted.close)

        grant = self.delegation_grant(
            "delegate_permission", PERMISSION, HOUR
        )

        with self.assertRaises(PermissionError):
            untrusted.delegate_permission(PERMISSION, grant)

        with self.assertRaises(PermissionError):
            untrusted.revoke_delegation(PERMISSION, grant)

    # KAIA granting within a delegation

    def test_kaia_cannot_grant_without_a_delegation(self):
        with self.assertRaises(AuthorityError):
            self.kaia_grant()

        self.assertFalse(self.held(self.staff_a))

    def test_refused_kaia_attempts_are_audited_and_leave_no_trace(self):
        with self.assertRaises(AuthorityError):
            self.kaia_grant()

        denials = self.denials()

        self.assertEqual(len(denials), 1)
        self.assertEqual(denials[0]["performed_by"], "KAIA")
        self.assertEqual(denials[0]["permission"], PERMISSION)
        self.assertIn(f"agent {self.staff_a}", denials[0]["detail"])
        self.assertIn("grant_permission", denials[0]["detail"])

        self.assertEqual(self.permissions.get_audit_log(), [])

    def test_kaia_grants_within_the_delegation(self):
        delegation_id = self.delegate()

        self.assertTrue(self.kaia_grant())
        self.assertTrue(self.held(self.staff_a))

        held = self.permissions.list_permissions(self.staff_a)

        self.assertEqual(len(held), 1)
        self.assertEqual(held[0]["granted_by"], "KAIA")
        self.assertEqual(held[0]["delegation_id"], delegation_id)
        self.assertEqual(held[0]["expires_at"], self.clock() + HOUR)

    def test_kaia_grant_is_audited_against_the_delegation(self):
        delegation_id = self.delegate()
        self.kaia_grant()

        entry = self.permissions.get_audit_log(self.staff_a)[0]

        self.assertEqual(entry["action"], "granted")
        self.assertEqual(entry["performed_by"], "KAIA")
        self.assertEqual(entry["delegation_id"], delegation_id)

    def test_granting_twice_changes_nothing(self):
        self.delegate()

        self.assertTrue(self.kaia_grant())
        self.assertFalse(self.kaia_grant())
        self.assertEqual(len(self.permissions.get_audit_log()), 1)

    def test_delegation_covers_only_its_own_permission(self):
        self.delegate(PERMISSION)

        with self.assertRaises(AuthorityError):
            self.kaia_grant(permission=OTHER)

        self.assertFalse(self.held(self.staff_a, OTHER))
        self.assertEqual(len(self.denials()), 1)

    def test_kaia_can_never_grant_ceo_only_permissions(self):
        from agents.permissions import CEO_ONLY_PERMISSIONS

        for permission in CEO_ONLY_PERMISSIONS:
            with self.subTest(permission=permission):
                with self.assertRaises(AuthorityError):
                    self.kaia_grant(permission=permission)

                self.assertFalse(self.held(self.staff_a, permission))

    def test_ceiling_holds_even_if_a_bad_delegation_row_exists(self):
        # No code path can create these rows. Insert them directly, as a
        # damaged or tampered database might hold, to show that KAIA's own
        # limit does not depend on the delegation table being clean.
        for permission in ("system.delete", "agents.permissions.manage"):
            self.permissions.connection.execute(
                "INSERT INTO delegations "
                "(permission, delegated_by, grant_id, created_at, "
                "expires_at) VALUES (?, 'CEO', ?, ?, ?)",
                (
                    permission,
                    f"planted-{permission}",
                    self.clock(),
                    self.clock() + HOUR,
                ),
            )
        self.permissions.connection.commit()

        for permission in ("system.delete", "agents.permissions.manage"):
            with self.subTest(permission=permission):
                with self.assertRaises(AuthorityError):
                    self.kaia_grant(permission=permission)

                self.assertFalse(self.held(self.staff_a, permission))

    def test_kaia_can_never_grant_the_management_permission(self):
        with self.assertRaises(AuthorityError):
            self.kaia_grant(permission="agents.permissions.manage")

        self.assertFalse(
            self.held(self.staff_a, "agents.permissions.manage")
        )

    def test_kaia_grant_rejects_bad_input(self):
        self.delegate()

        with self.assertRaises(ValueError):
            self.kaia_grant(agent_id=9999)

        for bad in (0, -1, True, "1", 1.0, None):
            with self.subTest(agent_id=bad):
                with self.assertRaises(ValueError):
                    self.permissions.kaia_grant_permission(
                        bad, PERMISSION
                    )

        for bad in ("made.up", None, ["research.web"]):
            with self.subTest(permission=bad):
                with self.assertRaises(ValueError):
                    self.permissions.kaia_grant_permission(
                        self.staff_a, bad
                    )

    def test_kaia_can_grant_to_several_staff(self):
        self.delegate()

        self.kaia_grant(self.staff_a)
        self.kaia_grant(self.staff_b)

        self.assertTrue(self.held(self.staff_a))
        self.assertTrue(self.held(self.staff_b))
        self.assertFalse(self.held(self.staff_c))

    def test_paused_agent_does_not_act_on_a_kaia_grant(self):
        self.delegate()
        self.kaia_grant()
        self.agents.update_status(self.staff_a, "paused")

        self.assertFalse(self.held(self.staff_a))

        self.agents.update_status(self.staff_a, "active")

        self.assertTrue(self.held(self.staff_a))

    # Expiry

    def test_kaia_grants_lapse_with_the_delegation(self):
        self.delegate(PERMISSION, HOUR)
        self.kaia_grant()

        self.clock.advance(HOUR - 1)
        self.assertTrue(self.held(self.staff_a))

        self.clock.advance(1)
        self.assertFalse(self.held(self.staff_a))
        self.assertEqual(
            self.permissions.list_permissions(self.staff_a), []
        )

    def test_expired_delegation_stops_kaia_granting(self):
        self.delegate(PERMISSION, HOUR)

        self.clock.advance(HOUR)

        with self.assertRaises(AuthorityError):
            self.kaia_grant()

        self.assertEqual(self.permissions.list_delegations(), [])
        self.assertEqual(
            len(self.permissions.list_delegations(active_only=False)), 1
        )

    def test_delegation_boundary_is_exclusive(self):
        self.delegate(PERMISSION, 60)

        self.clock.advance(59)
        self.assertTrue(self.kaia_grant())

        self.clock.advance(1)

        with self.assertRaises(AuthorityError):
            self.kaia_grant(self.staff_b)

    def test_expired_delegation_cannot_be_used_by_kaia_to_revoke(self):
        self.delegate(PERMISSION, HOUR)
        self.kaia_grant()

        self.clock.advance(HOUR)

        with self.assertRaises(AuthorityError):
            self.kaia_revoke()

    def test_lapsed_row_is_cleared_when_kaia_grants_again(self):
        self.delegate(PERMISSION, HOUR)
        self.kaia_grant()

        self.clock.advance(HOUR + 1)
        self.delegate(PERMISSION, HOUR)

        self.assertTrue(self.kaia_grant())
        self.assertTrue(self.held(self.staff_a))

        history = [
            (entry["action"], entry["performed_by"])
            for entry in reversed(
                self.permissions.get_audit_log(self.staff_a)
            )
        ]

        self.assertEqual(
            history,
            [("granted", "KAIA"), ("expired", "system"),
             ("granted", "KAIA")],
        )

    def test_a_newer_delegation_does_not_extend_older_grants(self):
        self.delegate(PERMISSION, HOUR)
        self.kaia_grant()

        self.delegate(PERMISSION, 2 * HOUR)

        self.clock.advance(HOUR + 1)

        self.assertFalse(self.held(self.staff_a))

        # KAIA can grant again, now under the longer delegation.
        self.assertTrue(self.kaia_grant())
        self.assertTrue(self.held(self.staff_a))

        self.clock.advance(HOUR - 2)
        self.assertTrue(self.held(self.staff_a))

        self.clock.advance(2)
        self.assertFalse(self.held(self.staff_a))

    # CEO revoking a delegation

    def test_revoking_a_delegation_withdraws_what_kaia_granted(self):
        delegation_id = self.delegate()
        self.kaia_grant(self.staff_a)
        self.kaia_grant(self.staff_b)

        result = self.withdraw_delegation()

        self.assertEqual(
            result,
            {"delegations_revoked": 1, "permissions_withdrawn": 2},
        )
        self.assertFalse(self.held(self.staff_a))
        self.assertFalse(self.held(self.staff_b))
        self.assertEqual(self.permissions.list_delegations(), [])

        revoked = self.permissions.list_delegations(active_only=False)

        self.assertIsNotNone(revoked[0]["revoked_at"])

        entry = self.permissions.get_audit_log(self.staff_a)[0]

        self.assertEqual(entry["action"], "revoked")
        self.assertEqual(entry["performed_by"], "CEO")
        self.assertEqual(entry["delegation_id"], delegation_id)

        self.assertEqual(
            self.delegation_actions(),
            ["delegated", "delegation_revoked"],
        )

    def test_kaia_cannot_grant_after_the_delegation_is_revoked(self):
        self.delegate()
        self.withdraw_delegation()

        with self.assertRaises(AuthorityError):
            self.kaia_grant()

    def test_revoking_a_delegation_leaves_ceo_grants_alone(self):
        self.delegate()
        self.kaia_grant(self.staff_a)
        self.ceo_grants(self.staff_c, PERMISSION)

        result = self.withdraw_delegation()

        self.assertEqual(result["permissions_withdrawn"], 1)
        self.assertFalse(self.held(self.staff_a))
        self.assertTrue(self.held(self.staff_c))

    def test_revoking_a_delegation_leaves_other_delegations_alone(self):
        self.delegate(PERMISSION)
        self.delegate(OTHER)
        self.kaia_grant(self.staff_a, PERMISSION)
        self.kaia_grant(self.staff_a, OTHER)

        self.withdraw_delegation(PERMISSION)

        self.assertFalse(self.held(self.staff_a, PERMISSION))
        self.assertTrue(self.held(self.staff_a, OTHER))
        self.assertEqual(
            [d["permission"] for d in self.permissions.list_delegations()],
            [OTHER],
        )

    def test_revoking_ends_every_delegation_in_force(self):
        self.delegate(PERMISSION, HOUR)
        self.delegate(PERMISSION, 2 * HOUR)
        self.kaia_grant(self.staff_a)

        result = self.withdraw_delegation()

        self.assertEqual(result["delegations_revoked"], 2)
        self.assertFalse(self.held(self.staff_a))
        self.assertEqual(self.permissions.list_delegations(), [])

    def test_revoking_with_nothing_delegated_does_nothing(self):
        grant = self.delegation_grant("revoke_delegation", PERMISSION)

        result = self.permissions.revoke_delegation(PERMISSION, grant)

        self.assertEqual(
            result,
            {"delegations_revoked": 0, "permissions_withdrawn": 0},
        )
        self.assertEqual(self.permissions.get_delegation_audit(), [])

        # The grant was not used up, so it still works once there is
        # something to revoke.
        self.delegate()

        result = self.permissions.revoke_delegation(PERMISSION, grant)

        self.assertEqual(result["delegations_revoked"], 1)

    def test_revoking_an_expired_delegation_does_nothing(self):
        self.delegate(PERMISSION, HOUR)
        self.clock.advance(HOUR)

        result = self.withdraw_delegation()

        self.assertEqual(result["delegations_revoked"], 0)

    def test_revocation_grant_cannot_be_used_twice(self):
        self.delegate()

        grant = self.delegation_grant("revoke_delegation", PERMISSION)

        self.permissions.revoke_delegation(PERMISSION, grant)

        self.delegate()

        with self.assertRaises(AuthorityError):
            self.permissions.revoke_delegation(PERMISSION, grant)

        self.assertEqual(len(self.permissions.list_delegations()), 1)

    def test_revocation_for_another_permission_is_refused(self):
        self.delegate(PERMISSION)

        grant = self.delegation_grant("revoke_delegation", OTHER)

        with self.assertRaises(AuthorityError):
            self.permissions.revoke_delegation(PERMISSION, grant)

        self.assertEqual(len(self.permissions.list_delegations()), 1)

    def test_forged_revocation_is_refused(self):
        self.delegate()

        grant = self.forge_delegation_grant(
            signing_key=Ed25519PrivateKey.generate(),
            action="revoke_delegation",
            duration=None,
        )

        with self.assertRaises(AuthorityError):
            self.permissions.revoke_delegation(PERMISSION, grant)

        self.assertEqual(len(self.permissions.list_delegations()), 1)

    # KAIA revoking

    def test_kaia_revokes_what_she_granted(self):
        self.delegate()
        self.kaia_grant()

        self.assertTrue(self.kaia_revoke())
        self.assertFalse(self.held(self.staff_a))

        entry = self.permissions.get_audit_log(self.staff_a)[0]

        self.assertEqual(entry["action"], "revoked")
        self.assertEqual(entry["performed_by"], "KAIA")

    def test_kaia_revoking_something_not_held_changes_nothing(self):
        self.delegate()

        self.assertFalse(self.kaia_revoke())
        self.assertEqual(self.permissions.get_audit_log(), [])

    def test_kaia_cannot_revoke_a_ceo_grant(self):
        self.delegate()
        self.ceo_grants(self.staff_a, PERMISSION)

        with self.assertRaises(AuthorityError):
            self.kaia_revoke()

        self.assertTrue(self.held(self.staff_a))
        self.assertEqual(len(self.denials()), 1)

    def test_kaia_cannot_revoke_without_a_delegation(self):
        self.ceo_grants(self.staff_a, PERMISSION)

        with self.assertRaises(AuthorityError):
            self.kaia_revoke()

        self.assertTrue(self.held(self.staff_a))

    # CEO direct grants alongside KAIA's

    def test_ceo_direct_grant_will_not_silently_overwrite_kaias(self):
        self.delegate()
        self.kaia_grant()

        with self.assertRaises(AuthorityError):
            self.ceo_grants(self.staff_a, PERMISSION)

        held = self.permissions.list_permissions(self.staff_a)

        self.assertEqual(held[0]["granted_by"], "KAIA")

    def test_refused_direct_grant_is_not_used_up(self):
        from tests.helpers import issue_grant

        self.delegate()
        self.kaia_grant()

        grant = issue_grant(
            self.authentication,
            self.authority,
            self.ceo_key,
            self.staff_a,
            "grant_permission",
            PERMISSION,
        )

        with self.assertRaises(AuthorityError):
            self.permissions.grant_permission(
                self.staff_a, PERMISSION, grant
            )

        self.ceo_revokes(self.staff_a, PERMISSION)

        # The same grant now works: nothing was recorded as consumed.
        self.assertTrue(
            self.permissions.grant_permission(
                self.staff_a, PERMISSION, grant
            )
        )
        self.assertEqual(
            self.permissions.list_permissions(self.staff_a)[0][
                "granted_by"
            ],
            "CEO",
        )

    def test_ceo_can_revoke_a_permission_kaia_granted(self):
        self.delegate()
        self.kaia_grant()

        self.assertTrue(self.ceo_revokes(self.staff_a, PERMISSION))
        self.assertFalse(self.held(self.staff_a))

        entry = self.permissions.get_audit_log(self.staff_a)[0]

        self.assertEqual(entry["performed_by"], "CEO")

    def test_ceo_can_grant_over_a_lapsed_kaia_grant(self):
        self.delegate(PERMISSION, HOUR)
        self.kaia_grant()
        self.clock.advance(HOUR)

        self.assertTrue(self.ceo_grants(self.staff_a, PERMISSION))
        self.assertTrue(self.held(self.staff_a))

        held = self.permissions.list_permissions(self.staff_a)

        self.assertEqual(held[0]["granted_by"], "CEO")
        self.assertIsNone(held[0]["expires_at"])

        # A CEO grant has no end date, so time passing does not remove it.
        self.clock.advance(10 * HOUR)

        self.assertTrue(self.held(self.staff_a))

    # The management permission

    def test_ceo_cannot_grant_the_management_permission_to_staff(self):
        with self.assertRaises(AuthorityError):
            self.ceo_grants(self.staff_a, "agents.permissions.manage")

        self.assertFalse(
            self.held(self.staff_a, "agents.permissions.manage")
        )

    def test_ceo_can_still_grant_other_ceo_only_permissions(self):
        self.assertTrue(self.ceo_grants(self.staff_a, "system.install"))
        self.assertTrue(self.held(self.staff_a, "system.install"))

    # Input checking added alongside delegation

    def test_check_permission_rejects_non_string_permissions(self):
        for bad in (["research.web"], None, 5, {"a": 1}):
            with self.subTest(permission=bad):
                with self.assertRaises(ValueError):
                    self.permissions.check_permission(self.staff_a, bad)


class DelegationMigrationTests(AuthorityTestCase):
    """A database made before delegation existed keeps working."""

    def build_old_database(self):
        """Create the earlier table layouts, holding one CEO-granted row."""

        self.permissions.close()

        connection = sqlite3.connect(str(self.db_path))
        connection.executescript("""
            DROP TABLE agent_permissions;
            DROP TABLE permission_audit;
            DROP TABLE delegations;
            DROP TABLE delegation_grant_usage;
            DROP TABLE delegation_audit;

            CREATE TABLE agent_permissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_id INTEGER NOT NULL,
                permission TEXT NOT NULL,
                granted_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (agent_id) REFERENCES agents(id),
                UNIQUE (agent_id, permission)
            );

            CREATE TABLE permission_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_id INTEGER NOT NULL,
                permission TEXT NOT NULL,
                action TEXT NOT NULL,
                performed_by TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
        """)

        connection.execute(
            "INSERT INTO agent_permissions "
            "(agent_id, permission, granted_by, created_at) "
            "VALUES (?, 'research.web', 'CEO', '2026-01-01T00:00:00+00:00')",
            (self.staff_a,),
        )
        connection.execute(
            "INSERT INTO permission_audit "
            "(agent_id, permission, action, performed_by, created_at) "
            "VALUES (?, 'research.web', 'granted', 'CEO', "
            "'2026-01-01T00:00:00+00:00')",
            (self.staff_a,),
        )
        connection.commit()
        connection.close()

    def reopen(self):
        manager = PermissionManager(
            db_path=self.db_path,
            grant_public_key=self.authority.public_key,
            clock=self.clock,
        )
        self.addCleanup(manager.close)
        self.permissions = manager

    def test_old_database_is_upgraded_in_place(self):
        self.build_old_database()
        self.reopen()

        columns = {
            row[1]
            for row in self.permissions.connection.execute(
                "PRAGMA table_info(agent_permissions)"
            )
        }
        self.assertTrue({"delegation_id", "expires_at"} <= columns)

        audit_columns = {
            row[1]
            for row in self.permissions.connection.execute(
                "PRAGMA table_info(permission_audit)"
            )
        }
        self.assertIn("delegation_id", audit_columns)

    def test_existing_ceo_grants_survive_and_never_expire(self):
        self.build_old_database()
        self.reopen()

        self.assertTrue(
            self.permissions.check_permission(
                self.staff_a, "research.web"
            )
        )

        self.clock.advance(365 * 24 * HOUR)

        self.assertTrue(
            self.permissions.check_permission(
                self.staff_a, "research.web"
            )
        )

        held = self.permissions.list_permissions(self.staff_a)

        self.assertEqual(held[0]["granted_by"], "CEO")
        self.assertIsNone(held[0]["delegation_id"])
        self.assertIsNone(held[0]["expires_at"])

        history = self.permissions.get_audit_log(self.staff_a)

        self.assertEqual(len(history), 1)
        self.assertIsNone(history[0]["delegation_id"])

    def test_delegation_works_on_an_upgraded_database(self):
        self.build_old_database()
        self.reopen()

        self.delegate("files.read")

        self.assertTrue(
            self.permissions.kaia_grant_permission(
                self.staff_b, "files.read"
            )
        )
        self.assertTrue(
            self.permissions.check_permission(
                self.staff_b, "files.read"
            )
        )

    def test_opening_an_upgraded_database_again_is_harmless(self):
        self.build_old_database()
        self.reopen()
        self.reopen()

        self.assertTrue(
            self.permissions.check_permission(
                self.staff_a, "research.web"
            )
        )


if __name__ == "__main__":
    unittest.main()
