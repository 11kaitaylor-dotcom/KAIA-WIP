import sqlite3
import tempfile
import unittest
from pathlib import Path

from core.tasks import TaskManager
from tests.helpers import FrozenUtc

ALL_STATUSES = (
    "pending",
    "in_progress",
    "completed",
    "cancelled",
    "blocked",
    "failed",
)


class TaskManagerTestCase(unittest.TestCase):
    """A task manager in a temporary folder."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        self.db_path = Path(temp.name) / "tasks.db"
        self.tasks = self.open_manager()

    def open_manager(self):
        manager = TaskManager(db_path=self.db_path)
        self.addCleanup(self._close_quietly, manager)
        return manager

    @staticmethod
    def _close_quietly(manager):
        try:
            manager.close()
        except sqlite3.ProgrammingError:
            pass  # already closed by the test

    def titles(self, tasks):
        return [task["title"] for task in tasks]


class CreateTaskTests(TaskManagerTestCase):

    def test_ids_count_up_from_one(self):
        self.assertEqual(self.tasks.create_task("first"), 1)
        self.assertEqual(self.tasks.create_task("second"), 2)

    def test_defaults(self):
        with FrozenUtc("core.tasks", 2026, 1, 2, 3, 4, 5):
            task_id = self.tasks.create_task("Write the report")

        self.assertEqual(
            self.tasks.get_task(task_id),
            {
                "id": task_id,
                "title": "Write the report",
                "description": "",
                "status": "pending",
                "priority": "normal",
                "assigned_to": "KAIA",
                "created_at": "2026-01-02T03:04:05+00:00",
                "deadline": None,
                "completed_at": None,
            },
        )

    def test_every_field_can_be_set(self):
        task_id = self.tasks.create_task(
            "Plan launch",
            description="Everything we need",
            priority="high",
            assigned_to="Research Agent",
            deadline="2026-02-01",
        )

        task = self.tasks.get_task(task_id)

        self.assertEqual(task["description"], "Everything we need")
        self.assertEqual(task["priority"], "high")
        self.assertEqual(task["assigned_to"], "Research Agent")
        self.assertEqual(task["deadline"], "2026-02-01")
        self.assertEqual(task["status"], "pending")

    def test_text_fields_are_stripped(self):
        task_id = self.tasks.create_task(
            "  Title \n",
            description="\t described  ",
            assigned_to="  Agent X ",
        )

        task = self.tasks.get_task(task_id)

        self.assertEqual(task["title"], "Title")
        self.assertEqual(task["description"], "described")
        self.assertEqual(task["assigned_to"], "Agent X")

    def test_priority_is_lowercased_and_stripped(self):
        task_id = self.tasks.create_task("t", priority="  HIGH ")

        self.assertEqual(self.tasks.get_task(task_id)["priority"], "high")

    def test_all_four_priorities_are_accepted(self):
        for priority in ("low", "normal", "high", "critical"):
            with self.subTest(priority=priority):
                task_id = self.tasks.create_task("t", priority=priority)

                self.assertEqual(
                    self.tasks.get_task(task_id)["priority"], priority
                )

    def test_an_unknown_priority_is_refused(self):
        for priority in ("urgent", "", "   ", "medium", "high!"):
            with self.subTest(priority=priority):
                with self.assertRaises(ValueError):
                    self.tasks.create_task("t", priority=priority)

        self.assertEqual(self.tasks.list_tasks(), [])

    def test_an_empty_or_blank_title_is_refused(self):
        for title in ("", "   ", "\n\t"):
            with self.subTest(title=title):
                with self.assertRaises(ValueError):
                    self.tasks.create_task(title)

        self.assertEqual(self.tasks.list_tasks(), [])

    def test_an_empty_or_blank_assignee_is_refused(self):
        for assignee in ("", "   "):
            with self.subTest(assignee=assignee):
                with self.assertRaises(ValueError):
                    self.tasks.create_task("t", assigned_to=assignee)

        self.assertEqual(self.tasks.list_tasks(), [])

    def test_non_text_input_is_refused_and_nothing_is_stored(self):
        cases = (
            {"title": None},
            {"title": 5},
            {"title": ["list"]},
            {"title": b"bytes"},
            {"title": "t", "description": None},
            {"title": "t", "description": 5},
            {"title": "t", "description": b"bytes"},
            {"title": "t", "priority": None},
            {"title": "t", "priority": 5},
            {"title": "t", "priority": b"high"},
            {"title": "t", "assigned_to": None},
            {"title": "t", "assigned_to": 5},
            {"title": "t", "assigned_to": b"bytes"},
        )

        for case in cases:
            with self.subTest(case=case):
                with self.assertRaises(ValueError):
                    self.tasks.create_task(**case)

        self.assertEqual(self.tasks.list_tasks(), [])

    def test_a_refused_task_does_not_use_up_an_id(self):
        with self.assertRaises(ValueError):
            self.tasks.create_task("")

        self.assertEqual(self.tasks.create_task("real"), 1)

    def test_quotes_and_sql_text_are_stored_as_plain_text(self):
        nasty = "x'); DROP TABLE tasks; --"

        task_id = self.tasks.create_task(
            nasty,
            description=nasty,
            assigned_to="o'brien",
            deadline=nasty,
        )

        task = self.tasks.get_task(task_id)

        self.assertEqual(task["title"], nasty)
        self.assertEqual(task["description"], nasty)
        self.assertEqual(task["assigned_to"], "o'brien")
        self.assertEqual(task["deadline"], nasty)
        self.assertEqual(len(self.tasks.list_tasks()), 1)

    def test_unicode_round_trips(self):
        task_id = self.tasks.create_task(
            "Café ☕ 日本語", description="🙂 — ok"
        )

        task = self.tasks.get_task(task_id)

        self.assertEqual(task["title"], "Café ☕ 日本語")
        self.assertEqual(task["description"], "🙂 — ok")


class GetAndListTests(TaskManagerTestCase):

    def test_an_unknown_id_returns_none(self):
        self.assertIsNone(self.tasks.get_task(1))

        self.tasks.create_task("one")

        self.assertIsNone(self.tasks.get_task(2))
        self.assertIsNone(self.tasks.get_task(0))
        self.assertIsNone(self.tasks.get_task(-1))

    def test_get_returns_the_requested_task_only(self):
        first = self.tasks.create_task("first")
        second = self.tasks.create_task("second")

        self.assertEqual(self.tasks.get_task(first)["title"], "first")
        self.assertEqual(self.tasks.get_task(second)["title"], "second")

    def test_an_empty_manager_lists_nothing(self):
        self.assertEqual(self.tasks.list_tasks(), [])
        self.assertEqual(self.tasks.list_tasks("pending"), [])

    def test_list_is_newest_first(self):
        for title in ("a", "b", "c"):
            self.tasks.create_task(title)

        self.assertEqual(self.titles(self.tasks.list_tasks()), ["c", "b", "a"])

    def test_list_can_filter_by_status(self):
        a = self.tasks.create_task("a")
        b = self.tasks.create_task("b")
        self.tasks.create_task("c")

        self.tasks.update_status(a, "in_progress")
        self.tasks.update_status(b, "completed")

        self.assertEqual(
            self.titles(self.tasks.list_tasks("pending")), ["c"]
        )
        self.assertEqual(
            self.titles(self.tasks.list_tasks("in_progress")), ["a"]
        )
        self.assertEqual(
            self.titles(self.tasks.list_tasks("completed")), ["b"]
        )

    def test_filtering_keeps_newest_first(self):
        for title in ("a", "b", "c"):
            self.tasks.create_task(title)

        self.assertEqual(
            self.titles(self.tasks.list_tasks("pending")), ["c", "b", "a"]
        )

    def test_an_unknown_status_filter_returns_nothing(self):
        self.tasks.create_task("a")

        self.assertEqual(self.tasks.list_tasks("nonsense"), [])
        self.assertEqual(self.tasks.list_tasks("Pending"), [])

    def test_an_empty_status_filter_means_all_tasks(self):
        self.tasks.create_task("a")
        self.tasks.create_task("b")

        self.assertEqual(len(self.tasks.list_tasks("")), 2)
        self.assertEqual(len(self.tasks.list_tasks(None)), 2)


class UpdateStatusTests(TaskManagerTestCase):

    def test_every_valid_status_is_accepted(self):
        for status in ALL_STATUSES:
            with self.subTest(status=status):
                task_id = self.tasks.create_task("t")

                self.assertTrue(self.tasks.update_status(task_id, status))
                self.assertEqual(
                    self.tasks.get_task(task_id)["status"], status
                )

    def test_an_unknown_status_is_refused_and_changes_nothing(self):
        task_id = self.tasks.create_task("t")
        self.tasks.update_status(task_id, "in_progress")

        for status in ("done", "", "Completed", "COMPLETED", "in progress"):
            with self.subTest(status=status):
                with self.assertRaises(ValueError):
                    self.tasks.update_status(task_id, status)

        self.assertEqual(
            self.tasks.get_task(task_id)["status"], "in_progress"
        )

    def test_a_status_that_is_not_text_is_refused(self):
        task_id = self.tasks.create_task("t")

        for status in (None, 1, ["completed"]):
            with self.subTest(status=status):
                with self.assertRaises((TypeError, ValueError)):
                    self.tasks.update_status(task_id, status)

        self.assertEqual(self.tasks.get_task(task_id)["status"], "pending")

    def test_an_unknown_task_returns_false(self):
        self.assertFalse(self.tasks.update_status(99, "completed"))

    def test_only_the_named_task_changes(self):
        a = self.tasks.create_task("a")
        b = self.tasks.create_task("b")

        self.tasks.update_status(a, "completed")

        self.assertEqual(self.tasks.get_task(a)["status"], "completed")
        self.assertEqual(self.tasks.get_task(b)["status"], "pending")
        self.assertIsNone(self.tasks.get_task(b)["completed_at"])

    def test_completing_a_task_records_when(self):
        with FrozenUtc("core.tasks", 2026, 1, 2, 3, 4, 5) as clock:
            task_id = self.tasks.create_task("t")

            clock.set(2026, 1, 3, 9, 30, 0)
            self.tasks.update_status(task_id, "completed")

        task = self.tasks.get_task(task_id)

        self.assertEqual(task["created_at"], "2026-01-02T03:04:05+00:00")
        self.assertEqual(task["completed_at"], "2026-01-03T09:30:00+00:00")

    def test_other_statuses_do_not_set_a_completion_time(self):
        for status in ALL_STATUSES:
            if status == "completed":
                continue

            with self.subTest(status=status):
                task_id = self.tasks.create_task("t")
                self.tasks.update_status(task_id, status)

                self.assertIsNone(self.tasks.get_task(task_id)["completed_at"])

    def test_reopening_a_completed_task_clears_the_completion_time(self):
        task_id = self.tasks.create_task("t")
        self.tasks.update_status(task_id, "completed")

        self.assertIsNotNone(self.tasks.get_task(task_id)["completed_at"])

        self.tasks.update_status(task_id, "in_progress")

        self.assertIsNone(self.tasks.get_task(task_id)["completed_at"])

    def test_completing_twice_records_the_latest_time(self):
        with FrozenUtc("core.tasks", 2026, 1, 1, 0, 0, 0) as clock:
            task_id = self.tasks.create_task("t")

            clock.set(2026, 1, 2, 0, 0, 0)
            self.tasks.update_status(task_id, "completed")

            clock.set(2026, 1, 5, 0, 0, 0)
            self.tasks.update_status(task_id, "completed")

        self.assertEqual(
            self.tasks.get_task(task_id)["completed_at"],
            "2026-01-05T00:00:00+00:00",
        )

    def test_changing_status_leaves_the_other_fields_alone(self):
        task_id = self.tasks.create_task(
            "t",
            description="d",
            priority="high",
            assigned_to="Agent",
            deadline="2026-03-01",
        )
        before = self.tasks.get_task(task_id)

        self.tasks.update_status(task_id, "blocked")

        after = self.tasks.get_task(task_id)
        before["status"] = "blocked"

        self.assertEqual(after, before)


class AssignTaskTests(TaskManagerTestCase):

    def test_assigning_changes_the_assignee(self):
        task_id = self.tasks.create_task("t")

        self.assertTrue(self.tasks.assign_task(task_id, "Agent B"))
        self.assertEqual(
            self.tasks.get_task(task_id)["assigned_to"], "Agent B"
        )

    def test_the_assignee_is_stripped(self):
        task_id = self.tasks.create_task("t")

        self.tasks.assign_task(task_id, "  Agent B \n")

        self.assertEqual(
            self.tasks.get_task(task_id)["assigned_to"], "Agent B"
        )

    def test_an_empty_assignee_is_refused_and_changes_nothing(self):
        task_id = self.tasks.create_task("t", assigned_to="Agent A")

        for assignee in ("", "   "):
            with self.subTest(assignee=assignee):
                with self.assertRaises(ValueError):
                    self.tasks.assign_task(task_id, assignee)

        self.assertEqual(
            self.tasks.get_task(task_id)["assigned_to"], "Agent A"
        )

    def test_an_assignee_that_is_not_text_is_refused(self):
        task_id = self.tasks.create_task("t", assigned_to="Agent A")

        for assignee in (None, 5, b"bytes"):
            with self.subTest(assignee=assignee):
                with self.assertRaises(ValueError):
                    self.tasks.assign_task(task_id, assignee)

        self.assertEqual(
            self.tasks.get_task(task_id)["assigned_to"], "Agent A"
        )

    def test_an_unknown_task_returns_false(self):
        self.assertFalse(self.tasks.assign_task(99, "Agent"))

    def test_only_the_named_task_changes(self):
        a = self.tasks.create_task("a", assigned_to="Agent A")
        b = self.tasks.create_task("b", assigned_to="Agent A")

        self.tasks.assign_task(a, "Agent B")

        self.assertEqual(self.tasks.get_task(b)["assigned_to"], "Agent A")

    def test_assigning_does_not_change_the_status(self):
        task_id = self.tasks.create_task("t")
        self.tasks.update_status(task_id, "blocked")

        self.tasks.assign_task(task_id, "Agent B")

        self.assertEqual(self.tasks.get_task(task_id)["status"], "blocked")


class DeleteTaskTests(TaskManagerTestCase):

    def test_delete_removes_only_that_task(self):
        a = self.tasks.create_task("a")
        b = self.tasks.create_task("b")

        self.assertTrue(self.tasks.delete_task(a))

        self.assertIsNone(self.tasks.get_task(a))
        self.assertEqual(self.tasks.get_task(b)["title"], "b")
        self.assertEqual(self.titles(self.tasks.list_tasks()), ["b"])

    def test_deleting_twice_or_an_unknown_task_returns_false(self):
        task_id = self.tasks.create_task("a")

        self.assertTrue(self.tasks.delete_task(task_id))
        self.assertFalse(self.tasks.delete_task(task_id))
        self.assertFalse(self.tasks.delete_task(99))

    def test_ids_are_never_reused_after_a_delete(self):
        # Reports refer to tasks by id and nothing links them in the
        # database, so a reused id would attach old reports to a new task.
        self.tasks.create_task("a")
        last = self.tasks.create_task("b")

        self.tasks.delete_task(last)

        self.assertEqual(self.tasks.create_task("c"), last + 1)

    def test_deleting_every_task_does_not_restart_the_ids(self):
        first = self.tasks.create_task("a")
        self.tasks.delete_task(first)

        self.assertEqual(self.tasks.create_task("b"), first + 1)


class PersistenceTests(TaskManagerTestCase):

    def test_tasks_survive_closing_and_reopening(self):
        with FrozenUtc("core.tasks", 2026, 1, 2, 3, 4, 5):
            task_id = self.tasks.create_task(
                "kept",
                description="d",
                priority="critical",
                assigned_to="Agent",
                deadline="2026-05-05",
            )

        self.tasks.update_status(task_id, "completed")
        before = self.tasks.get_task(task_id)
        self.tasks.close()

        reopened = self.open_manager()

        self.assertEqual(reopened.get_task(task_id), before)

    def test_reopening_does_not_wipe_or_duplicate_anything(self):
        self.tasks.create_task("once")
        self.tasks.close()

        self.open_manager().close()
        reopened = self.open_manager()

        self.assertEqual(len(reopened.list_tasks()), 1)

    def test_ids_continue_after_reopening(self):
        self.tasks.create_task("one")
        self.tasks.close()

        reopened = self.open_manager()

        self.assertEqual(reopened.create_task("two"), 2)

    def test_two_managers_on_different_files_are_independent(self):
        other = TaskManager(db_path=self.db_path.with_name("other.db"))
        self.addCleanup(other.close)

        self.tasks.create_task("only here")

        self.assertEqual(other.list_tasks(), [])

    def test_a_closed_manager_cannot_be_used(self):
        self.tasks.close()

        with self.assertRaises(sqlite3.ProgrammingError):
            self.tasks.list_tasks()


class KnownGapTests(TaskManagerTestCase):
    """
    Behaviour that works today but is probably not what is wanted.

    These tests describe what the code does now, so a change to it is
    noticed. When one is fixed on purpose, the test is changed with it.
    """

    def test_a_deadline_is_stored_without_being_checked(self):
        for deadline in ("not a date", "2026-13-45", "", "yesterday"):
            with self.subTest(deadline=deadline):
                task_id = self.tasks.create_task("t", deadline=deadline)

                self.assertEqual(
                    self.tasks.get_task(task_id)["deadline"], deadline
                )

    def test_a_deadline_in_the_past_is_accepted(self):
        task_id = self.tasks.create_task("t", deadline="1999-01-01")

        self.assertEqual(
            self.tasks.get_task(task_id)["deadline"], "1999-01-01"
        )

    def test_the_assignee_does_not_have_to_be_a_real_agent(self):
        task_id = self.tasks.create_task("t", assigned_to="nobody at all")

        self.assertEqual(
            self.tasks.get_task(task_id)["assigned_to"], "nobody at all"
        )

    def test_the_assignee_name_is_case_sensitive(self):
        task_id = self.tasks.create_task("t", assigned_to="kaia")

        self.assertEqual(self.tasks.get_task(task_id)["assigned_to"], "kaia")
        self.assertNotEqual(
            self.tasks.get_task(task_id)["assigned_to"], "KAIA"
        )

    def test_a_task_can_move_from_any_status_to_any_other(self):
        # There is no lifecycle at this level: a cancelled or completed task
        # can be set back to pending. Only the engine blocks reports on
        # closed tasks.
        task_id = self.tasks.create_task("t")

        for status in ("cancelled", "pending", "completed", "failed", "pending"):
            self.assertTrue(self.tasks.update_status(task_id, status))
            self.assertEqual(self.tasks.get_task(task_id)["status"], status)


if __name__ == "__main__":
    unittest.main()
