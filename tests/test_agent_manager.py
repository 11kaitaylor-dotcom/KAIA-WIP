import sqlite3
import tempfile
import unittest
from pathlib import Path

from agents.manager import AgentManager
from tests.helpers import AuthorityTestCase, FrozenUtc


class AgentManagerTestCase(unittest.TestCase):
    """An agent registry in a temporary folder."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        self.db_path = Path(temp.name) / "agents.db"
        self.agents = self.open_manager()

    def open_manager(self):
        manager = AgentManager(db_path=self.db_path)
        self.addCleanup(self._close_quietly, manager)
        return manager

    @staticmethod
    def _close_quietly(manager):
        try:
            manager.close()
        except sqlite3.ProgrammingError:
            pass  # already closed by the test

    def register(self, name="Agent", department="Research", role="Analyst",
                 **kwargs):
        return self.agents.register_agent(name, department, role, **kwargs)

    def names(self, agents):
        return [agent["name"] for agent in agents]


class RegisterAgentTests(AgentManagerTestCase):

    def test_ids_count_up_from_one(self):
        self.assertEqual(self.register("A"), 1)
        self.assertEqual(self.register("B"), 2)

    def test_defaults(self):
        with FrozenUtc("agents.manager", 2026, 1, 2, 3, 4, 5):
            agent_id = self.register("Scout", "Research", "Analyst")

        self.assertEqual(
            self.agents.get_agent(agent_id),
            {
                "id": agent_id,
                "name": "Scout",
                "department": "Research",
                "role": "Analyst",
                "description": "",
                "capabilities": [],
                "status": "active",
                "created_at": "2026-01-02T03:04:05+00:00",
            },
        )

    def test_every_field_can_be_set(self):
        agent_id = self.register(
            "Scout",
            "Research",
            "Analyst",
            description="Finds things",
            capabilities=["search", "summarise"],
        )

        agent = self.agents.get_agent(agent_id)

        self.assertEqual(agent["description"], "Finds things")
        self.assertEqual(agent["capabilities"], ["search", "summarise"])

    def test_text_fields_are_stripped(self):
        agent_id = self.register(
            "  Scout \n", "\tResearch ", " Analyst  ", description="  d \n"
        )

        agent = self.agents.get_agent(agent_id)

        self.assertEqual(agent["name"], "Scout")
        self.assertEqual(agent["department"], "Research")
        self.assertEqual(agent["role"], "Analyst")
        self.assertEqual(agent["description"], "d")

    def test_name_department_and_role_are_all_required(self):
        for name, department, role in (
            ("", "Research", "Analyst"),
            ("Scout", "", "Analyst"),
            ("Scout", "Research", ""),
            ("   ", "Research", "Analyst"),
            ("Scout", "   ", "Analyst"),
            ("Scout", "Research", "   "),
        ):
            with self.subTest(name=name, department=department, role=role):
                with self.assertRaises(ValueError):
                    self.agents.register_agent(name, department, role)

        self.assertEqual(self.agents.list_agents(), [])

    def test_non_text_input_is_refused_and_nothing_is_stored(self):
        cases = (
            (None, "Research", "Analyst"),
            ("Scout", None, "Analyst"),
            ("Scout", "Research", None),
            (5, "Research", "Analyst"),
            ("Scout", 5, "Analyst"),
            ("Scout", "Research", 5),
            (b"Scout", "Research", "Analyst"),
            ("Scout", b"Research", "Analyst"),
            ("Scout", "Research", b"Analyst"),
        )

        for name, department, role in cases:
            with self.subTest(name=name, department=department, role=role):
                with self.assertRaises(ValueError):
                    self.agents.register_agent(name, department, role)

        self.assertEqual(self.agents.list_agents(), [])

    def test_a_description_that_is_not_text_is_refused(self):
        for description in (None, 5, ["x"], b"bytes"):
            with self.subTest(description=description):
                with self.assertRaises(ValueError):
                    self.register(description=description)

        self.assertEqual(self.agents.list_agents(), [])

    def test_capabilities_must_be_a_list(self):
        for capabilities in (
            "search", ("search",), {"search": 1}, 5, "", (), {}, 0, False,
        ):
            with self.subTest(capabilities=capabilities):
                with self.assertRaises(ValueError):
                    self.register(capabilities=capabilities)

        self.assertEqual(self.agents.list_agents(), [])

    def test_every_capability_must_be_a_non_empty_string(self):
        for capabilities in (
            [""],
            ["   "],
            ["ok", ""],
            [5],
            [None],
            ["ok", None],
            [["nested"]],
            [b"bytes"],
        ):
            with self.subTest(capabilities=capabilities):
                with self.assertRaises(ValueError):
                    self.register(capabilities=capabilities)

        self.assertEqual(self.agents.list_agents(), [])

    def test_none_or_an_empty_list_means_no_capabilities(self):
        for capabilities in (None, []):
            with self.subTest(capabilities=capabilities):
                agent_id = self.register(
                    f"agent-{capabilities!r}", capabilities=capabilities
                )

                self.assertEqual(
                    self.agents.get_agent(agent_id)["capabilities"], []
                )

    def test_capabilities_keep_their_order_and_text(self):
        agent_id = self.register(
            capabilities=["zeta", "alpha", "it's", 'say "hi"', "日本語 ☕"]
        )

        self.assertEqual(
            self.agents.get_agent(agent_id)["capabilities"],
            ["zeta", "alpha", "it's", 'say "hi"', "日本語 ☕"],
        )

    def test_capabilities_are_stored_as_given_not_stripped(self):
        # Only the check strips: " padded " passes but is kept as written.
        agent_id = self.register(capabilities=[" padded "])

        self.assertEqual(
            self.agents.get_agent(agent_id)["capabilities"], [" padded "]
        )

    def test_the_callers_list_is_not_changed_or_shared(self):
        capabilities = ["search"]
        agent_id = self.register(capabilities=capabilities)

        capabilities.append("added later")

        self.assertEqual(
            self.agents.get_agent(agent_id)["capabilities"], ["search"]
        )

    def test_a_duplicate_name_is_refused_and_the_first_is_kept(self):
        self.register("Scout", "Research", "Analyst")

        with self.assertRaisesRegex(
            ValueError, "An agent with that name already exists."
        ):
            self.register("Scout", "Finance", "Clerk")

        self.assertEqual(len(self.agents.list_agents()), 1)
        self.assertEqual(self.agents.get_agent(1)["department"], "Research")

    def test_a_duplicate_after_stripping_is_also_refused(self):
        self.register("Scout")

        with self.assertRaises(ValueError):
            self.register("  Scout  ")

        self.assertEqual(len(self.agents.list_agents()), 1)

    def test_a_refused_agent_does_not_use_up_an_id(self):
        with self.assertRaises(ValueError):
            self.register("")

        self.assertEqual(self.register("Real"), 1)

    def test_quotes_and_sql_text_are_stored_as_plain_text(self):
        nasty = "x'); DROP TABLE agents; --"

        agent_id = self.register(
            nasty, "o'brien", "role", description=nasty
        )

        agent = self.agents.get_agent(agent_id)

        self.assertEqual(agent["name"], nasty)
        self.assertEqual(agent["department"], "o'brien")
        self.assertEqual(agent["description"], nasty)
        self.assertEqual(len(self.agents.list_agents()), 1)


class GetAgentTests(AgentManagerTestCase):

    def test_an_unknown_id_returns_none(self):
        self.assertIsNone(self.agents.get_agent(1))

        self.register()

        self.assertIsNone(self.agents.get_agent(2))
        self.assertIsNone(self.agents.get_agent(0))
        self.assertIsNone(self.agents.get_agent(-1))

    def test_get_returns_the_requested_agent_only(self):
        a = self.register("A")
        b = self.register("B")

        self.assertEqual(self.agents.get_agent(a)["name"], "A")
        self.assertEqual(self.agents.get_agent(b)["name"], "B")

    def test_capabilities_come_back_as_a_real_list(self):
        agent_id = self.register(capabilities=["one", "two"])

        capabilities = self.agents.get_agent(agent_id)["capabilities"]

        self.assertIsInstance(capabilities, list)
        self.assertEqual(capabilities, ["one", "two"])


class ListAgentsTests(AgentManagerTestCase):

    def fill(self):
        self.register("A", "Research", "r")
        self.register("B", "Finance", "r")
        self.register("C", "Research", "r")
        self.register("D", "Finance", "r")

        self.agents.update_status(3, "paused")
        self.agents.update_status(4, "retired")

    def test_an_empty_registry_lists_nothing(self):
        self.assertEqual(self.agents.list_agents(), [])
        self.assertEqual(self.agents.list_agents(department="x"), [])
        self.assertEqual(self.agents.list_agents(status="active"), [])

    def test_list_is_oldest_first(self):
        self.fill()

        self.assertEqual(
            self.names(self.agents.list_agents()), ["A", "B", "C", "D"]
        )

    def test_list_can_filter_by_department(self):
        self.fill()

        self.assertEqual(
            self.names(self.agents.list_agents(department="Research")),
            ["A", "C"],
        )

    def test_list_can_filter_by_status(self):
        self.fill()

        self.assertEqual(
            self.names(self.agents.list_agents(status="active")),
            ["A", "B"],
        )
        self.assertEqual(
            self.names(self.agents.list_agents(status="paused")), ["C"]
        )
        self.assertEqual(
            self.names(self.agents.list_agents(status="retired")), ["D"]
        )

    def test_filtering_by_department_and_status_needs_both_to_match(self):
        self.fill()

        self.assertEqual(
            self.names(
                self.agents.list_agents(
                    department="Research", status="active"
                )
            ),
            ["A"],
        )
        self.assertEqual(
            self.agents.list_agents(department="Finance", status="paused"),
            [],
        )

    def test_the_department_filter_is_an_exact_match(self):
        self.fill()

        self.assertEqual(self.agents.list_agents(department="research"), [])
        self.assertEqual(self.agents.list_agents(department="Resear"), [])

    def test_an_unknown_status_filter_returns_nothing(self):
        self.fill()

        self.assertEqual(self.agents.list_agents(status="nonsense"), [])

    def test_an_empty_filter_means_no_filter(self):
        self.fill()

        self.assertEqual(len(self.agents.list_agents(department="")), 4)
        self.assertEqual(len(self.agents.list_agents(status="")), 4)
        self.assertEqual(len(self.agents.list_agents(None, None)), 4)

    def test_listed_agents_have_real_capability_lists(self):
        self.register("Caps", capabilities=["x"])

        (agent,) = self.agents.list_agents()

        self.assertEqual(agent["capabilities"], ["x"])


class UpdateStatusTests(AgentManagerTestCase):

    def test_every_valid_status_is_accepted(self):
        for status in ("active", "paused", "retired"):
            with self.subTest(status=status):
                agent_id = self.register(f"agent-{status}")

                self.assertTrue(self.agents.update_status(agent_id, status))
                self.assertEqual(
                    self.agents.get_agent(agent_id)["status"], status
                )

    def test_an_unknown_status_is_refused_and_changes_nothing(self):
        agent_id = self.register()
        self.agents.update_status(agent_id, "paused")

        for status in ("disabled", "", "Active", "PAUSED", "inactive"):
            with self.subTest(status=status):
                with self.assertRaises(ValueError):
                    self.agents.update_status(agent_id, status)

        self.assertEqual(self.agents.get_agent(agent_id)["status"], "paused")

    def test_a_status_that_is_not_text_is_refused(self):
        agent_id = self.register()

        for status in (None, 1, ["paused"]):
            with self.subTest(status=status):
                with self.assertRaises((TypeError, ValueError)):
                    self.agents.update_status(agent_id, status)

        self.assertEqual(self.agents.get_agent(agent_id)["status"], "active")

    def test_an_unknown_agent_returns_false(self):
        self.assertFalse(self.agents.update_status(99, "paused"))

    def test_only_the_named_agent_changes(self):
        a = self.register("A")
        b = self.register("B")

        self.agents.update_status(a, "paused")

        self.assertEqual(self.agents.get_agent(a)["status"], "paused")
        self.assertEqual(self.agents.get_agent(b)["status"], "active")

    def test_changing_status_leaves_the_other_fields_alone(self):
        agent_id = self.register(
            "Scout", "Research", "Analyst",
            description="d", capabilities=["a", "b"],
        )
        before = self.agents.get_agent(agent_id)

        self.agents.update_status(agent_id, "retired")

        after = self.agents.get_agent(agent_id)
        before["status"] = "retired"

        self.assertEqual(after, before)


class PersistenceTests(AgentManagerTestCase):

    def test_agents_survive_closing_and_reopening(self):
        agent_id = self.register(
            "Scout", "Research", "Analyst",
            description="d", capabilities=["a", "b"],
        )
        self.agents.update_status(agent_id, "paused")
        before = self.agents.get_agent(agent_id)
        self.agents.close()

        reopened = self.open_manager()

        self.assertEqual(reopened.get_agent(agent_id), before)

    def test_reopening_does_not_wipe_or_duplicate_anything(self):
        self.register()
        self.agents.close()

        self.open_manager().close()
        reopened = self.open_manager()

        self.assertEqual(len(reopened.list_agents()), 1)

    def test_ids_continue_after_reopening(self):
        self.register("A")
        self.agents.close()

        reopened = self.open_manager()

        self.assertEqual(reopened.register_agent("B", "d", "r"), 2)

    def test_two_registries_on_different_files_are_independent(self):
        other = AgentManager(db_path=self.db_path.with_name("other.db"))
        self.addCleanup(other.close)

        self.register()

        self.assertEqual(other.list_agents(), [])
        self.assertEqual(other.register_agent("Agent", "d", "r"), 1)

    def test_a_closed_registry_cannot_be_used(self):
        self.agents.close()

        with self.assertRaises(sqlite3.ProgrammingError):
            self.agents.list_agents()


class RefusedRegistrationLeavesTheDatabaseFreeTests(AuthorityTestCase):
    """
    The agent registry and the permission manager share one database file.
    A refused registration must not leave a write lock behind, or the next
    permission change fails with "database is locked".
    """

    def setUp(self):
        super().setUp()

        # The default wait is five seconds. A lock shows up just as well
        # after a fraction of that.
        self.permissions.connection.execute("PRAGMA busy_timeout = 300")

    def test_the_agent_connection_is_not_left_in_a_transaction(self):
        with self.assertRaises(ValueError):
            self.agents.register_agent("Staff A", "Research", "Analyst")

        self.assertFalse(self.agents.connection.in_transaction)

    def test_the_ceo_can_grant_a_permission_after_a_refused_duplicate(self):
        with self.assertRaises(ValueError):
            self.agents.register_agent("Staff A", "Research", "Analyst")

        self.ceo_grants(self.staff_a, "research.web")

        self.assertTrue(
            self.permissions.check_permission(self.staff_a, "research.web")
        )

    def test_a_second_connection_can_write_after_a_refused_duplicate(self):
        with self.assertRaises(ValueError):
            self.agents.register_agent("Staff A", "Research", "Analyst")

        other = sqlite3.connect(str(self.db_path), timeout=0.3)
        self.addCleanup(other.close)

        with other:
            other.execute(
                "UPDATE agents SET description = 'written' WHERE id = ?",
                (self.staff_b,),
            )

        self.assertEqual(
            self.agents.get_agent(self.staff_b)["description"], "written"
        )

    def test_registering_still_works_after_a_refused_duplicate(self):
        with self.assertRaises(ValueError):
            self.agents.register_agent("Staff A", "Research", "Analyst")

        new_id = self.agents.register_agent("Staff D", "Research", "Analyst")

        self.assertEqual(self.agents.get_agent(new_id)["name"], "Staff D")


class KnownGapTests(AgentManagerTestCase):
    """
    Behaviour that works today but is probably not what is wanted.

    These tests describe what the code does now, so a change to it is
    noticed. When one is fixed on purpose, the test is changed with it.
    """

    def test_names_are_unique_only_when_the_case_matches(self):
        self.register("Scout")

        self.assertEqual(self.register("scout"), 2)
        self.assertEqual(self.register("SCOUT"), 3)

    def test_a_staff_agent_can_take_the_name_of_the_coo(self):
        # Tasks are tied to agents by name, and new tasks go to "KAIA" by
        # default, so an agent called KAIA matches those tasks.
        self.assertEqual(self.register("KAIA"), 1)
        self.assertEqual(self.register("kaia"), 2)
        self.assertEqual(self.register("CEO"), 3)

    def test_a_retired_agent_can_be_made_active_again(self):
        agent_id = self.register()

        self.agents.update_status(agent_id, "retired")
        self.assertTrue(self.agents.update_status(agent_id, "active"))

        self.assertEqual(self.agents.get_agent(agent_id)["status"], "active")

    def test_the_lookup_converts_ids_that_are_not_whole_numbers(self):
        # SQLite quietly converts these to the number 1. Sessions refuse the
        # same values, so this is only about the plain registry lookup.
        agent_id = self.register()

        self.assertEqual(agent_id, 1)

        for value in ("1", 1.0, True, " 1", "01"):
            with self.subTest(value=value):
                agent = self.agents.get_agent(value)

                self.assertIsNotNone(agent)
                self.assertEqual(agent["id"], 1)

        self.assertIsNone(self.agents.get_agent("1abc"))


if __name__ == "__main__":
    unittest.main()
