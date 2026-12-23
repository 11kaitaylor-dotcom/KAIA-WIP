import sqlite3
import tempfile
import unittest
from pathlib import Path

from core.reports import ReportManager
from tests.helpers import FrozenUtc

OUTCOMES = ("progress", "completed", "blocked", "failed")


class ReportManagerTestCase(unittest.TestCase):
    """A report manager in a temporary folder."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        self.db_path = Path(temp.name) / "reports.db"
        self.reports = self.open_manager()

    def open_manager(self):
        manager = ReportManager(db_path=self.db_path)
        self.addCleanup(self._close_quietly, manager)
        return manager

    @staticmethod
    def _close_quietly(manager):
        try:
            manager.close()
        except sqlite3.ProgrammingError:
            pass  # already closed by the test

    def submit(self, task_id=1, agent_id=1, name="Agent", outcome="progress",
               content="Some work"):
        return self.reports.submit_report(
            task_id, agent_id, name, outcome, content
        )

    def contents(self, reports):
        return [report["content"] for report in reports]


class SubmitReportTests(ReportManagerTestCase):

    def test_ids_count_up_from_one(self):
        self.assertEqual(self.submit(), 1)
        self.assertEqual(self.submit(), 2)

    def test_stores_every_field_and_a_utc_timestamp(self):
        with FrozenUtc("core.reports", 2026, 1, 2, 3, 4, 5):
            report_id = self.submit(
                task_id=7,
                agent_id=3,
                name="Research Agent",
                outcome="completed",
                content="Found three sources",
            )

        self.assertEqual(
            self.reports.get_report(report_id),
            {
                "id": report_id,
                "task_id": 7,
                "agent_id": 3,
                "agent_name": "Research Agent",
                "outcome": "completed",
                "content": "Found three sources",
                "created_at": "2026-01-02T03:04:05+00:00",
            },
        )

    def test_name_and_content_are_stripped(self):
        report_id = self.submit(name="  Agent \n", content="\t text  ")

        report = self.reports.get_report(report_id)

        self.assertEqual(report["agent_name"], "Agent")
        self.assertEqual(report["content"], "text")

    def test_outcome_is_lowercased_and_stripped(self):
        report_id = self.submit(outcome="  COMPLETED ")

        self.assertEqual(
            self.reports.get_report(report_id)["outcome"], "completed"
        )

    def test_all_four_outcomes_are_accepted(self):
        for outcome in OUTCOMES:
            with self.subTest(outcome=outcome):
                report_id = self.submit(outcome=outcome)

                self.assertEqual(
                    self.reports.get_report(report_id)["outcome"], outcome
                )

    def test_an_unknown_outcome_is_refused(self):
        for outcome in ("done", "", "   ", "success", "in_progress"):
            with self.subTest(outcome=outcome):
                with self.assertRaises(ValueError):
                    self.submit(outcome=outcome)

        self.assertEqual(self.reports.list_reports(), [])

    def test_an_empty_or_blank_agent_name_is_refused(self):
        for name in ("", "   "):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    self.submit(name=name)

        self.assertEqual(self.reports.list_reports(), [])

    def test_empty_or_blank_content_is_refused(self):
        for content in ("", "   ", "\n\t"):
            with self.subTest(content=content):
                with self.assertRaises(ValueError):
                    self.submit(content=content)

        self.assertEqual(self.reports.list_reports(), [])

    def test_non_text_input_is_refused_and_nothing_is_stored(self):
        cases = (
            {"name": None},
            {"name": 5},
            {"name": b"bytes"},
            {"outcome": None},
            {"outcome": 5},
            {"outcome": b"progress"},
            {"content": None},
            {"content": 5},
            {"content": b"bytes"},
        )

        for case in cases:
            with self.subTest(case=case):
                with self.assertRaises(ValueError):
                    self.submit(**case)

        self.assertEqual(self.reports.list_reports(), [])

    def test_a_refused_report_does_not_use_up_an_id(self):
        with self.assertRaises(ValueError):
            self.submit(content="")

        self.assertEqual(self.submit(), 1)

    def test_quotes_and_sql_text_are_stored_as_plain_text(self):
        nasty = "x'); DROP TABLE reports; --"

        report_id = self.submit(name="o'brien", content=nasty)

        report = self.reports.get_report(report_id)

        self.assertEqual(report["agent_name"], "o'brien")
        self.assertEqual(report["content"], nasty)
        self.assertEqual(len(self.reports.list_reports()), 1)

    def test_unicode_and_multiline_content_round_trips(self):
        text = "Café ☕\n日本語\n\n🙂"

        report_id = self.submit(content=text)

        self.assertEqual(self.reports.get_report(report_id)["content"], text)


class GetAndListTests(ReportManagerTestCase):

    def test_an_unknown_id_returns_none(self):
        self.assertIsNone(self.reports.get_report(1))

        self.submit()

        self.assertIsNone(self.reports.get_report(2))
        self.assertIsNone(self.reports.get_report(0))

    def test_an_empty_manager_lists_nothing(self):
        self.assertEqual(self.reports.list_reports(), [])
        self.assertEqual(self.reports.list_reports(task_id=1), [])
        self.assertEqual(self.reports.list_reports(agent_id=1), [])

    def test_list_is_newest_first(self):
        self.submit(content="first")
        self.submit(content="second")
        self.submit(content="third")

        self.assertEqual(
            self.contents(self.reports.list_reports()),
            ["third", "second", "first"],
        )

    def fill(self):
        self.submit(task_id=1, agent_id=1, content="t1 a1 first")
        self.submit(task_id=1, agent_id=2, content="t1 a2")
        self.submit(task_id=2, agent_id=1, content="t2 a1")
        self.submit(task_id=1, agent_id=1, content="t1 a1 second")

    def test_list_can_filter_by_task(self):
        self.fill()

        self.assertEqual(
            self.contents(self.reports.list_reports(task_id=1)),
            ["t1 a1 second", "t1 a2", "t1 a1 first"],
        )
        self.assertEqual(
            self.contents(self.reports.list_reports(task_id=2)),
            ["t2 a1"],
        )

    def test_list_can_filter_by_agent(self):
        self.fill()

        self.assertEqual(
            self.contents(self.reports.list_reports(agent_id=2)),
            ["t1 a2"],
        )
        self.assertEqual(
            len(self.reports.list_reports(agent_id=1)),
            3,
        )

    def test_filtering_by_task_and_agent_needs_both_to_match(self):
        self.fill()

        self.assertEqual(
            self.contents(
                self.reports.list_reports(task_id=1, agent_id=1)
            ),
            ["t1 a1 second", "t1 a1 first"],
        )
        self.assertEqual(
            self.reports.list_reports(task_id=2, agent_id=2),
            [],
        )

    def test_filtering_by_an_id_with_no_reports_returns_nothing(self):
        self.fill()

        self.assertEqual(self.reports.list_reports(task_id=99), [])
        self.assertEqual(self.reports.list_reports(agent_id=99), [])

    def test_a_filter_of_zero_is_a_real_filter_not_no_filter(self):
        self.fill()

        self.assertEqual(self.reports.list_reports(task_id=0), [])
        self.assertEqual(self.reports.list_reports(agent_id=0), [])

    def test_each_report_has_exactly_the_expected_fields(self):
        self.submit()

        (report,) = self.reports.list_reports()

        self.assertEqual(
            set(report),
            {
                "id",
                "task_id",
                "agent_id",
                "agent_name",
                "outcome",
                "content",
                "created_at",
            },
        )


class PersistenceTests(ReportManagerTestCase):

    def test_reports_survive_closing_and_reopening(self):
        report_id = self.submit(content="kept")
        before = self.reports.get_report(report_id)
        self.reports.close()

        reopened = self.open_manager()

        self.assertEqual(reopened.get_report(report_id), before)

    def test_reopening_does_not_wipe_or_duplicate_anything(self):
        self.submit()
        self.reports.close()

        self.open_manager().close()
        reopened = self.open_manager()

        self.assertEqual(len(reopened.list_reports()), 1)

    def test_ids_continue_after_reopening(self):
        self.submit()
        self.reports.close()

        reopened = self.open_manager()

        self.assertEqual(
            reopened.submit_report(1, 1, "Agent", "progress", "more"), 2
        )

    def test_two_managers_on_different_files_are_independent(self):
        other = ReportManager(db_path=self.db_path.with_name("other.db"))
        self.addCleanup(other.close)

        self.submit()

        self.assertEqual(other.list_reports(), [])

    def test_a_closed_manager_cannot_be_used(self):
        self.reports.close()

        with self.assertRaises(sqlite3.ProgrammingError):
            self.reports.list_reports()


class KnownGapTests(ReportManagerTestCase):
    """
    Behaviour that works today but is probably not what is wanted.

    The report manager on its own checks only the text fields. The engine
    adds the agent, task and assignment checks. These tests describe what
    the manager does now, so a change to it is noticed.
    """

    def test_a_report_can_be_filed_for_a_task_that_does_not_exist(self):
        report_id = self.submit(task_id=9999)

        self.assertEqual(self.reports.get_report(report_id)["task_id"], 9999)

    def test_a_report_can_be_filed_by_an_agent_that_does_not_exist(self):
        report_id = self.submit(agent_id=9999, name="Ghost")

        self.assertEqual(self.reports.get_report(report_id)["agent_id"], 9999)

    def test_the_agent_name_is_not_checked_against_the_agent_id(self):
        report_id = self.submit(agent_id=1, name="Somebody Else")

        self.assertEqual(
            self.reports.get_report(report_id)["agent_name"], "Somebody Else"
        )

    def test_task_and_agent_ids_are_not_checked_for_type(self):
        # SQLite quietly stores whatever it is given in these columns.
        report_id = self.submit(task_id="not a number", agent_id="also text")

        report = self.reports.get_report(report_id)

        self.assertEqual(report["task_id"], "not a number")
        self.assertEqual(report["agent_id"], "also text")


if __name__ == "__main__":
    unittest.main()
