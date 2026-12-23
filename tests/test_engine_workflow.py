import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from core.engine import KAIAEngine
from tests.helpers import FrozenUtc, isolated_engine_databases, quiet

NOT_RUNNING = "KAIA is not running."


class EngineWorkflowTestCase(unittest.TestCase):
    """
    A running engine with temporary databases and two staff agents.

    Agent A and Agent B are registered straight away. Tests that need a
    task make one with new_task().
    """

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp_path = Path(temp.name)

        patch = isolated_engine_databases(self.temp_path)
        patch.__enter__()
        self.addCleanup(patch.__exit__, None, None, None)

        self.kaia = self.make_engine()

        with quiet():
            self.kaia.start()

        self.addCleanup(self.stop_engine)

        self.agent_a = self.kaia.register_agent(
            "Agent A", "Research", "Analyst"
        )
        self.agent_b = self.kaia.register_agent(
            "Agent B", "Finance", "Analyst"
        )

    def make_engine(self):
        return KAIAEngine(
            agent_db_path=self.temp_path / "agents.db",
            grant_public_key=Ed25519PrivateKey.generate().public_key(),
            tool_audit_db_path=self.temp_path / "tool_audit.db",
        )

    def stop_engine(self):
        if self.kaia.running:
            with quiet():
                self.kaia.stop()

    def new_task(self, title="Task", agent_id=None, **kwargs):
        """Create a task, and assign it to the agent if one is given."""

        task_id = self.kaia.create_task(title, **kwargs)

        if agent_id is not None:
            self.assertTrue(self.kaia.assign_task(task_id, agent_id))

        return task_id

    def status_of(self, task_id):
        return self.kaia.get_task(task_id)["status"]

    def report(self, task_id, agent_id, outcome="progress", content="Work"):
        return self.kaia.submit_agent_report(
            task_id, agent_id, outcome, content
        )

    def assert_report_refused(self, message, *args):
        """A report is refused, with this message, and nothing is stored."""

        reports_before = self.kaia.get_agent_reports()

        with self.assertRaisesRegex(ValueError, message):
            self.kaia.submit_agent_report(*args)

        self.assertEqual(self.kaia.get_agent_reports(), reports_before)


class NotRunningTests(EngineWorkflowTestCase):

    def calls(self):
        return {
            "remember": lambda k: k.remember("notes", "x"),
            "recall": lambda k: k.recall(),
            "create_task": lambda k: k.create_task("t"),
            "get_task": lambda k: k.get_task(1),
            "list_tasks": lambda k: k.list_tasks(),
            "update_task_status": lambda k: k.update_task_status(1, "failed"),
            "assign_task": lambda k: k.assign_task(1, 1),
            "submit_agent_report": lambda k: k.submit_agent_report(
                1, 1, "progress", "x"
            ),
            "get_agent_reports": lambda k: k.get_agent_reports(),
            "register_agent": lambda k: k.register_agent("N", "D", "R"),
            "get_agent": lambda k: k.get_agent(1),
            "list_agents": lambda k: k.list_agents(),
            "update_agent_status": lambda k: k.update_agent_status(
                1, "paused"
            ),
        }

    def test_nothing_works_before_start(self):
        engine = self.make_engine()

        for name, call in self.calls().items():
            with self.subTest(method=name):
                with self.assertRaisesRegex(RuntimeError, NOT_RUNNING):
                    call(engine)

    def test_nothing_works_after_stop(self):
        with quiet():
            self.kaia.stop()

        for name, call in self.calls().items():
            with self.subTest(method=name):
                with self.assertRaisesRegex(RuntimeError, NOT_RUNNING):
                    call(self.kaia)

    def test_a_refused_call_before_start_creates_no_data(self):
        engine = self.make_engine()

        with self.assertRaises(RuntimeError):
            engine.create_task("t")

        self.assertIsNone(engine.tasks)
        self.assertIsNone(engine.memory)


class RestartTests(EngineWorkflowTestCase):

    def test_everything_survives_a_stop_and_start(self):
        self.kaia.remember("notes", "kept")
        task_id = self.new_task("Kept task", self.agent_a)
        report_id = self.report(task_id, self.agent_a, "progress", "Kept")
        self.kaia.update_agent_status(self.agent_b, "paused")

        with quiet():
            self.kaia.stop()
            self.kaia.start()

        self.assertEqual(
            [m["content"] for m in self.kaia.recall()], ["kept"]
        )
        self.assertEqual(self.kaia.get_task(task_id)["title"], "Kept task")
        self.assertEqual(self.status_of(task_id), "in_progress")
        self.assertEqual(
            self.kaia.get_agent_reports()[0]["id"], report_id
        )
        self.assertEqual(
            self.kaia.get_agent(self.agent_b)["status"], "paused"
        )
        self.assertEqual(len(self.kaia.list_agents()), 2)


class MemoryThroughTheEngineTests(EngineWorkflowTestCase):

    def test_remember_and_recall_round_trip(self):
        memory_id = self.kaia.remember("preferences", "Likes tea")

        (row,) = self.kaia.recall()

        self.assertEqual(row["id"], memory_id)
        self.assertEqual(row["category"], "preferences")
        self.assertEqual(row["content"], "Likes tea")

    def test_recall_passes_search_category_and_limit_through(self):
        self.kaia.remember("people", "Alice likes tea")
        self.kaia.remember("people", "Alice likes coffee")
        self.kaia.remember("places", "Alice lives in Paris")

        rows = self.kaia.recall("Alice", "people", 1)

        self.assertEqual([r["content"] for r in rows], ["Alice likes coffee"])

    def test_bad_input_is_refused_by_the_engine_too(self):
        with self.assertRaises(ValueError):
            self.kaia.remember("notes", "   ")

        with self.assertRaises(ValueError):
            self.kaia.recall(limit=0)

        self.assertEqual(self.kaia.recall(), [])


class TasksThroughTheEngineTests(EngineWorkflowTestCase):

    def test_create_passes_every_field_through(self):
        task_id = self.kaia.create_task(
            "Plan",
            "Details",
            "critical",
            "Someone",
            "2026-06-01",
        )

        task = self.kaia.get_task(task_id)

        self.assertEqual(task["title"], "Plan")
        self.assertEqual(task["description"], "Details")
        self.assertEqual(task["priority"], "critical")
        self.assertEqual(task["assigned_to"], "Someone")
        self.assertEqual(task["deadline"], "2026-06-01")

    def test_a_new_task_goes_to_kaia_by_default(self):
        task_id = self.kaia.create_task("Plain")

        self.assertEqual(self.kaia.get_task(task_id)["assigned_to"], "KAIA")
        self.assertEqual(self.status_of(task_id), "pending")

    def test_list_and_status_update_work(self):
        a = self.kaia.create_task("a")
        b = self.kaia.create_task("b")

        self.assertTrue(self.kaia.update_task_status(a, "completed"))
        self.assertFalse(self.kaia.update_task_status(999, "completed"))

        self.assertEqual(
            [t["title"] for t in self.kaia.list_tasks("completed")], ["a"]
        )
        self.assertEqual(
            [t["title"] for t in self.kaia.list_tasks()], ["b", "a"]
        )
        self.assertEqual(self.status_of(b), "pending")

    def test_bad_input_is_refused_by_the_engine_too(self):
        with self.assertRaises(ValueError):
            self.kaia.create_task("")

        with self.assertRaises(ValueError):
            self.kaia.update_task_status(1, "nonsense")

        self.assertEqual(self.kaia.list_tasks(), [])


class AssignTaskTests(EngineWorkflowTestCase):

    def test_assigning_uses_the_agents_registered_name(self):
        task_id = self.new_task()

        self.assertTrue(self.kaia.assign_task(task_id, self.agent_a))

        self.assertEqual(
            self.kaia.get_task(task_id)["assigned_to"], "Agent A"
        )

    def test_a_task_can_be_moved_from_one_agent_to_another(self):
        task_id = self.new_task(agent_id=self.agent_a)

        self.kaia.assign_task(task_id, self.agent_b)

        self.assertEqual(
            self.kaia.get_task(task_id)["assigned_to"], "Agent B"
        )

    def test_assigning_does_not_change_the_status(self):
        task_id = self.new_task()
        self.kaia.update_task_status(task_id, "blocked")

        self.kaia.assign_task(task_id, self.agent_a)

        self.assertEqual(self.status_of(task_id), "blocked")

    def test_an_unknown_agent_is_refused(self):
        task_id = self.new_task()

        with self.assertRaisesRegex(ValueError, "Agent does not exist."):
            self.kaia.assign_task(task_id, 999)

        self.assertEqual(self.kaia.get_task(task_id)["assigned_to"], "KAIA")

    def test_a_paused_or_retired_agent_is_refused(self):
        task_id = self.new_task()

        for status in ("paused", "retired"):
            with self.subTest(status=status):
                self.kaia.update_agent_status(self.agent_a, status)

                with self.assertRaisesRegex(ValueError, "Agent is not active."):
                    self.kaia.assign_task(task_id, self.agent_a)

        self.assertEqual(self.kaia.get_task(task_id)["assigned_to"], "KAIA")

    def test_an_agent_that_is_active_again_can_be_assigned(self):
        task_id = self.new_task()
        self.kaia.update_agent_status(self.agent_a, "paused")
        self.kaia.update_agent_status(self.agent_a, "active")

        self.assertTrue(self.kaia.assign_task(task_id, self.agent_a))

    def test_an_unknown_task_returns_false(self):
        self.assertFalse(self.kaia.assign_task(999, self.agent_a))

    def test_the_agent_is_checked_before_the_task(self):
        with self.assertRaisesRegex(ValueError, "Agent does not exist."):
            self.kaia.assign_task(999, 999)


class SubmitReportTests(EngineWorkflowTestCase):

    def test_each_outcome_sets_the_matching_task_status(self):
        expected = {
            "progress": "in_progress",
            "completed": "completed",
            "blocked": "blocked",
            "failed": "failed",
        }

        for outcome, status in expected.items():
            with self.subTest(outcome=outcome):
                task_id = self.new_task(outcome, self.agent_a)

                self.report(task_id, self.agent_a, outcome)

                self.assertEqual(self.status_of(task_id), status)

    def test_the_report_is_stored_with_details_from_the_registry(self):
        task_id = self.new_task(agent_id=self.agent_a)

        report_id = self.report(
            task_id, self.agent_a, "progress", "  Halfway there \n"
        )

        (report,) = self.kaia.get_agent_reports()

        self.assertEqual(report["id"], report_id)
        self.assertEqual(report["task_id"], task_id)
        self.assertEqual(report["agent_id"], self.agent_a)
        self.assertEqual(report["agent_name"], "Agent A")
        self.assertEqual(report["outcome"], "progress")
        self.assertEqual(report["content"], "Halfway there")

    def test_the_outcome_is_normalised_in_the_report_and_the_status(self):
        task_id = self.new_task(agent_id=self.agent_a)

        self.report(task_id, self.agent_a, "  Completed ")

        self.assertEqual(self.status_of(task_id), "completed")
        self.assertEqual(
            self.kaia.get_agent_reports()[0]["outcome"], "completed"
        )

    def test_completing_a_task_records_when(self):
        task_id = self.new_task(agent_id=self.agent_a)

        with FrozenUtc("core.tasks", 2026, 3, 4, 5, 6, 7):
            self.report(task_id, self.agent_a, "completed")

        self.assertEqual(
            self.kaia.get_task(task_id)["completed_at"],
            "2026-03-04T05:06:07+00:00",
        )

    def test_a_whole_task_lifecycle(self):
        task_id = self.new_task("Research the market")

        self.kaia.assign_task(task_id, self.agent_a)
        self.assertEqual(self.status_of(task_id), "pending")

        self.report(task_id, self.agent_a, "progress", "Started")
        self.assertEqual(self.status_of(task_id), "in_progress")

        self.report(task_id, self.agent_a, "blocked", "Need data")
        self.assertEqual(self.status_of(task_id), "blocked")

        self.report(task_id, self.agent_a, "progress", "Got data")
        self.assertEqual(self.status_of(task_id), "in_progress")

        self.report(task_id, self.agent_a, "completed", "Done")
        self.assertEqual(self.status_of(task_id), "completed")
        self.assertIsNotNone(self.kaia.get_task(task_id)["completed_at"])

        self.assertEqual(
            [r["content"] for r in self.kaia.get_agent_reports(task_id)],
            ["Done", "Got data", "Need data", "Started"],
        )

    def test_a_blocked_task_can_carry_on_and_finish(self):
        task_id = self.new_task(agent_id=self.agent_a)

        self.report(task_id, self.agent_a, "blocked")
        self.report(task_id, self.agent_a, "completed")

        self.assertEqual(self.status_of(task_id), "completed")

    def test_a_finished_task_accepts_no_more_reports(self):
        task_id = self.new_task(agent_id=self.agent_a)
        self.report(task_id, self.agent_a, "completed")

        self.assert_report_refused(
            "Task is already closed.", task_id, self.agent_a, "progress", "x"
        )

        self.assertEqual(self.status_of(task_id), "completed")

    def test_a_cancelled_task_accepts_no_more_reports(self):
        task_id = self.new_task(agent_id=self.agent_a)
        self.kaia.update_task_status(task_id, "cancelled")

        self.assert_report_refused(
            "Task is already closed.", task_id, self.agent_a, "progress", "x"
        )

        self.assertEqual(self.status_of(task_id), "cancelled")

    def test_an_unknown_agent_is_refused(self):
        task_id = self.new_task(agent_id=self.agent_a)

        self.assert_report_refused(
            "Agent does not exist.", task_id, 999, "progress", "x"
        )

        self.assertEqual(self.status_of(task_id), "pending")

    def test_a_paused_or_retired_agent_is_refused(self):
        task_id = self.new_task(agent_id=self.agent_a)

        for status in ("paused", "retired"):
            with self.subTest(status=status):
                self.kaia.update_agent_status(self.agent_a, status)

                self.assert_report_refused(
                    "Agent is not active.",
                    task_id, self.agent_a, "progress", "x",
                )

        self.assertEqual(self.status_of(task_id), "pending")

    def test_an_agent_that_is_active_again_can_report(self):
        task_id = self.new_task(agent_id=self.agent_a)
        self.kaia.update_agent_status(self.agent_a, "paused")
        self.kaia.update_agent_status(self.agent_a, "active")

        self.report(task_id, self.agent_a)

        self.assertEqual(self.status_of(task_id), "in_progress")

    def test_an_unknown_task_is_refused(self):
        self.assert_report_refused(
            "Task does not exist.", 999, self.agent_a, "progress", "x"
        )

    def test_a_task_assigned_to_another_agent_is_refused(self):
        task_id = self.new_task(agent_id=self.agent_b)

        self.assert_report_refused(
            "Task is not assigned to this agent.",
            task_id, self.agent_a, "completed", "x",
        )

        self.assertEqual(self.status_of(task_id), "pending")

    def test_a_task_nobody_has_assigned_is_refused(self):
        task_id = self.new_task()

        self.assert_report_refused(
            "Task is not assigned to this agent.",
            task_id, self.agent_a, "progress", "x",
        )

    def test_an_agent_loses_the_right_to_report_when_the_task_moves(self):
        task_id = self.new_task(agent_id=self.agent_a)
        self.report(task_id, self.agent_a, "progress", "From A")

        self.kaia.assign_task(task_id, self.agent_b)

        self.assert_report_refused(
            "Task is not assigned to this agent.",
            task_id, self.agent_a, "progress", "Still A?",
        )

        self.report(task_id, self.agent_b, "completed", "From B")

        self.assertEqual(
            [
                (r["agent_name"], r["content"])
                for r in self.kaia.get_agent_reports(task_id)
            ],
            [("Agent B", "From B"), ("Agent A", "From A")],
        )

    def test_an_invalid_outcome_is_refused_and_changes_nothing(self):
        task_id = self.new_task(agent_id=self.agent_a)

        for outcome in ("done", "", "   ", "in_progress", "success"):
            with self.subTest(outcome=outcome):
                self.assert_report_refused(
                    "Invalid report outcome.",
                    task_id, self.agent_a, outcome, "x",
                )

        self.assertEqual(self.status_of(task_id), "pending")

    def test_blank_content_is_refused_and_the_task_stays_as_it_was(self):
        task_id = self.new_task(agent_id=self.agent_a)

        for content in ("", "   ", "\n\t"):
            with self.subTest(content=content):
                self.assert_report_refused(
                    "Report content cannot be empty.",
                    task_id, self.agent_a, "completed", content,
                )

        self.assertEqual(self.status_of(task_id), "pending")
        self.assertIsNone(self.kaia.get_task(task_id)["completed_at"])

    def test_non_text_outcome_or_content_is_refused_and_changes_nothing(self):
        task_id = self.new_task(agent_id=self.agent_a)

        for outcome, content in (
            (None, "x"),
            (5, "x"),
            (b"completed", "x"),
            ("completed", None),
            ("completed", 5),
            ("completed", b"bytes"),
        ):
            with self.subTest(outcome=outcome, content=content):
                with self.assertRaises(ValueError):
                    self.kaia.submit_agent_report(
                        task_id, self.agent_a, outcome, content
                    )

        self.assertEqual(self.kaia.get_agent_reports(), [])
        self.assertEqual(self.status_of(task_id), "pending")

    def test_checks_run_in_a_fixed_order(self):
        # Several things wrong at once: the first failed check is reported.
        closed = self.new_task(agent_id=self.agent_b)
        self.kaia.update_task_status(closed, "completed")

        self.kaia.update_agent_status(self.agent_a, "paused")

        # Agent before task.
        self.assert_report_refused(
            "Agent does not exist.", 999, 999, "bad outcome", ""
        )
        # Active before task.
        self.assert_report_refused(
            "Agent is not active.", 999, self.agent_a, "bad outcome", ""
        )

        self.kaia.update_agent_status(self.agent_a, "active")

        # Task exists before assignment.
        self.assert_report_refused(
            "Task does not exist.", 999, self.agent_a, "bad outcome", ""
        )
        # Assignment before closed.
        self.assert_report_refused(
            "Task is not assigned to this agent.",
            closed, self.agent_a, "bad outcome", "",
        )
        # Closed before outcome.
        self.assert_report_refused(
            "Task is already closed.",
            closed, self.agent_b, "bad outcome", "",
        )

        open_task = self.new_task(agent_id=self.agent_a)

        # Outcome before content.
        self.assert_report_refused(
            "Invalid report outcome.",
            open_task, self.agent_a, "bad outcome", "",
        )

    def test_reports_can_be_listed_by_task_and_by_agent(self):
        task_a = self.new_task("A's task", self.agent_a)
        task_b = self.new_task("B's task", self.agent_b)

        self.report(task_a, self.agent_a, "progress", "a1")
        self.report(task_b, self.agent_b, "progress", "b1")
        self.report(task_a, self.agent_a, "completed", "a2")

        def contents(**filters):
            return [
                r["content"]
                for r in self.kaia.get_agent_reports(**filters)
            ]

        self.assertEqual(contents(), ["a2", "b1", "a1"])
        self.assertEqual(contents(task_id=task_a), ["a2", "a1"])
        self.assertEqual(contents(task_id=task_b), ["b1"])
        self.assertEqual(contents(agent_id=self.agent_b), ["b1"])
        self.assertEqual(
            contents(task_id=task_a, agent_id=self.agent_b), []
        )

    def test_tasks_and_agents_do_not_interfere_with_each_other(self):
        task_a = self.new_task("A's task", self.agent_a)
        task_b = self.new_task("B's task", self.agent_b)

        self.report(task_a, self.agent_a, "completed")

        self.assertEqual(self.status_of(task_a), "completed")
        self.assertEqual(self.status_of(task_b), "pending")

        self.report(task_b, self.agent_b, "failed")

        self.assertEqual(self.status_of(task_a), "completed")
        self.assertEqual(self.status_of(task_b), "failed")


class AgentRegistrationTests(EngineWorkflowTestCase):

    def test_a_duplicate_agent_name_is_refused_with_a_clear_error(self):
        with self.assertRaisesRegex(
            ValueError, "An agent with that name already exists."
        ):
            self.kaia.register_agent("Agent A", "Research", "Analyst")

        self.assertEqual(len(self.kaia.list_agents()), 2)

    def test_the_ceo_database_is_not_locked_by_a_refused_duplicate(self):
        # The engine's agent registry and permission manager share a file.
        self.kaia.permissions.connection.execute("PRAGMA busy_timeout = 300")

        with self.assertRaises(ValueError):
            self.kaia.register_agent("Agent A", "Research", "Analyst")

        # Any write on the shared file would fail if the lock was left.
        self.assertTrue(
            self.kaia.update_agent_status(self.agent_b, "paused")
        )
        self.assertFalse(self.kaia.agents.connection.in_transaction)


class KnownGapTests(EngineWorkflowTestCase):
    """
    Behaviour that works today but is probably not what is wanted.

    These tests describe what the engine does now, so a change to it is
    noticed. When one is fixed on purpose, the test is changed with it.
    """

    def test_a_staff_agent_called_kaia_can_report_on_every_default_task(self):
        impostor = self.kaia.register_agent("KAIA", "Ops", "Impostor")
        task_id = self.kaia.create_task("Left with the COO")

        self.report(task_id, impostor, "completed", "Not the real KAIA")

        self.assertEqual(self.status_of(task_id), "completed")

    def test_a_failed_task_can_still_be_reported_on_and_completed(self):
        task_id = self.new_task(agent_id=self.agent_a)
        self.report(task_id, self.agent_a, "failed")

        self.report(task_id, self.agent_a, "completed")

        self.assertEqual(self.status_of(task_id), "completed")

    def test_the_engine_can_complete_a_task_without_any_report(self):
        # Engine methods are host-level and are not permission-checked.
        task_id = self.new_task(agent_id=self.agent_a)

        self.assertTrue(self.kaia.update_task_status(task_id, "completed"))

        self.assertEqual(self.status_of(task_id), "completed")
        self.assertEqual(self.kaia.get_agent_reports(), [])

    def test_a_closed_task_can_be_reopened_by_the_engine(self):
        task_id = self.new_task(agent_id=self.agent_a)
        self.report(task_id, self.agent_a, "completed")

        self.kaia.update_task_status(task_id, "pending")
        self.report(task_id, self.agent_a, "progress")

        self.assertEqual(self.status_of(task_id), "in_progress")

    def test_reports_outlive_the_task_they_belong_to(self):
        task_id = self.new_task(agent_id=self.agent_a)
        self.report(task_id, self.agent_a, "progress", "Orphan to be")

        self.kaia.tasks.delete_task(task_id)

        self.assertIsNone(self.kaia.get_task(task_id))
        self.assertEqual(
            [r["content"] for r in self.kaia.get_agent_reports(task_id)],
            ["Orphan to be"],
        )

    def test_a_task_can_be_given_to_a_name_that_is_not_an_agent(self):
        task_id = self.kaia.create_task("t", assigned_to="Nobody")

        self.assertEqual(self.kaia.get_task(task_id)["assigned_to"], "Nobody")


if __name__ == "__main__":
    unittest.main()
