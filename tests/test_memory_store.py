import sqlite3
import tempfile
import unittest
from pathlib import Path

from memory.store import MemoryStore
from tests.helpers import FrozenUtc


class MemoryStoreTestCase(unittest.TestCase):
    """A memory store in a temporary folder."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        self.db_path = Path(temp.name) / "memory.db"
        self.store = self.open_store()

    def open_store(self):
        store = MemoryStore(db_path=self.db_path)
        self.addCleanup(self._close_quietly, store)
        return store

    @staticmethod
    def _close_quietly(store):
        try:
            store.close()
        except sqlite3.ProgrammingError:
            pass  # already closed by the test


class RememberTests(MemoryStoreTestCase):

    def test_returns_ids_that_count_up_from_one(self):
        first = self.store.remember("notes", "one")
        second = self.store.remember("notes", "two")

        self.assertEqual(first, 1)
        self.assertEqual(second, 2)

    def test_stores_the_fields_and_a_utc_timestamp(self):
        with FrozenUtc("memory.store", 2026, 1, 2, 3, 4, 5):
            memory_id = self.store.remember("preferences", "Likes tea")

        (row,) = self.store.recall()

        self.assertEqual(row["id"], memory_id)
        self.assertEqual(row["category"], "preferences")
        self.assertEqual(row["content"], "Likes tea")
        self.assertEqual(row["created_at"], "2026-01-02T03:04:05+00:00")

    def test_category_and_content_are_stripped(self):
        self.store.remember("  notes \n", "\t padded content  ")

        (row,) = self.store.recall()

        self.assertEqual(row["category"], "notes")
        self.assertEqual(row["content"], "padded content")

    def test_inner_whitespace_is_kept(self):
        self.store.remember("notes", "line one\nline  two")

        (row,) = self.store.recall()

        self.assertEqual(row["content"], "line one\nline  two")

    def test_empty_or_blank_category_is_refused(self):
        for category in ("", "   ", "\n\t"):
            with self.subTest(category=category):
                with self.assertRaises(ValueError):
                    self.store.remember(category, "content")

        self.assertEqual(self.store.recall(), [])

    def test_empty_or_blank_content_is_refused(self):
        for content in ("", "   ", "\n\t"):
            with self.subTest(content=content):
                with self.assertRaises(ValueError):
                    self.store.remember("notes", content)

        self.assertEqual(self.store.recall(), [])

    def test_non_text_input_is_refused_and_nothing_is_stored(self):
        bad_values = (None, 5, 1.5, b"bytes", ["list"], {"a": 1})

        for value in bad_values:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    self.store.remember(value, "content")

                with self.assertRaises(ValueError):
                    self.store.remember("notes", value)

        self.assertEqual(self.store.recall(), [])

    def test_a_refused_memory_does_not_use_up_an_id(self):
        with self.assertRaises(ValueError):
            self.store.remember("notes", "")

        self.assertEqual(self.store.remember("notes", "real"), 1)

    def test_quotes_and_sql_text_are_stored_as_plain_text(self):
        nasty = "x'); DROP TABLE memories; --"

        self.store.remember("it's", nasty)

        (row,) = self.store.recall()

        self.assertEqual(row["category"], "it's")
        self.assertEqual(row["content"], nasty)
        self.assertEqual(len(self.store.recall()), 1)

    def test_unicode_round_trips(self):
        text = "Café ☕ — 日本語 — 🙂"

        self.store.remember("unicode", text)

        (row,) = self.store.recall()

        self.assertEqual(row["content"], text)

    def test_long_content_round_trips(self):
        text = "word " * 20000

        self.store.remember("long", text)

        (row,) = self.store.recall()

        self.assertEqual(row["content"], text.strip())


class PersistenceTests(MemoryStoreTestCase):

    def test_memories_survive_closing_and_reopening(self):
        self.store.remember("notes", "kept")
        self.store.close()

        reopened = self.open_store()

        (row,) = reopened.recall()

        self.assertEqual(row["content"], "kept")

    def test_reopening_does_not_wipe_or_duplicate_anything(self):
        self.store.remember("notes", "once")
        self.store.close()

        self.open_store().close()
        reopened = self.open_store()

        self.assertEqual(len(reopened.recall()), 1)

    def test_ids_continue_after_reopening(self):
        self.store.remember("notes", "one")
        self.store.close()

        reopened = self.open_store()

        self.assertEqual(reopened.remember("notes", "two"), 2)

    def test_two_stores_on_different_files_are_independent(self):
        other_path = self.db_path.with_name("other.db")
        other = MemoryStore(db_path=other_path)
        self.addCleanup(other.close)

        self.store.remember("notes", "only here")

        self.assertEqual(other.recall(), [])

    def test_a_closed_store_cannot_be_used(self):
        self.store.close()

        with self.assertRaises(sqlite3.ProgrammingError):
            self.store.recall()


class RecallTests(MemoryStoreTestCase):

    def fill(self):
        self.store.remember("people", "Alice likes tea")
        self.store.remember("people", "Bob likes coffee")
        self.store.remember("places", "Paris has a tower")
        self.store.remember("places", "Alice lives in Paris")

    def contents(self, rows):
        return [row["content"] for row in rows]

    def test_an_empty_store_returns_an_empty_list(self):
        self.assertEqual(self.store.recall(), [])

    def test_results_are_newest_first(self):
        self.fill()

        self.assertEqual(
            self.contents(self.store.recall()),
            [
                "Alice lives in Paris",
                "Paris has a tower",
                "Bob likes coffee",
                "Alice likes tea",
            ],
        )

    def test_limit_keeps_the_newest_memories(self):
        self.fill()

        self.assertEqual(
            self.contents(self.store.recall(limit=2)),
            ["Alice lives in Paris", "Paris has a tower"],
        )

    def test_limit_of_one_returns_one_row(self):
        self.fill()

        self.assertEqual(len(self.store.recall(limit=1)), 1)

    def test_a_limit_above_the_row_count_returns_everything(self):
        self.fill()

        self.assertEqual(len(self.store.recall(limit=1000)), 4)

    def test_the_default_limit_is_twenty(self):
        for number in range(25):
            self.store.remember("bulk", f"item {number}")

        rows = self.store.recall()

        self.assertEqual(len(rows), 20)
        self.assertEqual(rows[0]["content"], "item 24")
        self.assertEqual(rows[-1]["content"], "item 5")

    def test_a_limit_below_one_is_refused(self):
        self.fill()

        for limit in (0, -1, -100):
            with self.subTest(limit=limit):
                with self.assertRaises(ValueError):
                    self.store.recall(limit=limit)

    def test_a_limit_that_is_not_a_whole_number_is_refused(self):
        self.fill()

        for limit in ("5", None, [1], 2.5, True, False):
            with self.subTest(limit=limit):
                with self.assertRaises(ValueError):
                    self.store.recall(limit=limit)

    def test_a_search_or_category_that_is_not_text_is_refused(self):
        self.fill()

        for value in (5, 1.5, b"bytes", ["x"], True, 0):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    self.store.recall(search=value)

                with self.assertRaises(ValueError):
                    self.store.recall(category=value)

    def test_search_matches_part_of_the_content(self):
        self.fill()

        self.assertEqual(
            self.contents(self.store.recall(search="Paris")),
            ["Alice lives in Paris", "Paris has a tower"],
        )

    def test_search_ignores_upper_and_lower_case_for_plain_letters(self):
        self.fill()

        self.assertEqual(
            len(self.store.recall(search="ALICE")),
            2,
        )

    def test_search_looks_at_content_and_not_at_the_category(self):
        self.fill()

        self.assertEqual(self.store.recall(search="people"), [])

    def test_search_with_no_match_returns_an_empty_list(self):
        self.fill()

        self.assertEqual(self.store.recall(search="zebra"), [])

    def test_category_must_match_exactly(self):
        self.fill()

        self.assertEqual(
            self.contents(self.store.recall(category="people")),
            ["Bob likes coffee", "Alice likes tea"],
        )
        self.assertEqual(self.store.recall(category="peop"), [])
        self.assertEqual(self.store.recall(category="People"), [])

    def test_search_and_category_must_both_match(self):
        self.fill()

        self.assertEqual(
            self.contents(
                self.store.recall(search="Alice", category="places")
            ),
            ["Alice lives in Paris"],
        )

    def test_search_and_category_and_limit_work_together(self):
        for number in range(5):
            self.store.remember("people", f"Alice {number}")

        self.store.remember("places", "Alice elsewhere")

        rows = self.store.recall(
            search="Alice", category="people", limit=2
        )

        self.assertEqual(
            self.contents(rows),
            ["Alice 4", "Alice 3"],
        )

    def test_an_empty_search_or_category_means_no_filter(self):
        self.fill()

        self.assertEqual(len(self.store.recall(search="")), 4)
        self.assertEqual(len(self.store.recall(category="")), 4)
        self.assertEqual(len(self.store.recall(search=None)), 4)

    def test_a_search_containing_a_quote_does_not_break_the_query(self):
        self.store.remember("notes", "it's fine")

        self.assertEqual(
            self.contents(self.store.recall(search="it's")),
            ["it's fine"],
        )
        self.assertEqual(
            self.store.recall(search="x' OR '1'='1"),
            [],
        )

    def test_a_category_containing_sql_matches_nothing(self):
        self.fill()

        self.assertEqual(
            self.store.recall(category="people' OR '1'='1"),
            [],
        )

    def test_percent_in_a_search_matches_only_a_real_percent(self):
        self.store.remember("notes", "50% off")
        self.store.remember("notes", "5000 items")

        self.assertEqual(
            self.contents(self.store.recall(search="50%")), ["50% off"]
        )
        self.assertEqual(
            self.contents(self.store.recall(search="%")), ["50% off"]
        )

    def test_underscore_in_a_search_matches_only_a_real_underscore(self):
        self.store.remember("notes", "a_b")
        self.store.remember("notes", "axb")

        self.assertEqual(
            self.contents(self.store.recall(search="a_b")), ["a_b"]
        )
        self.assertEqual(
            self.contents(self.store.recall(search="_")), ["a_b"]
        )

    def test_backslash_in_a_search_matches_only_a_real_backslash(self):
        self.store.remember("notes", "path C:\\temp")
        self.store.remember("notes", "path C:/temp")
        self.store.remember("notes", "100%\\_done")

        self.assertEqual(
            self.contents(self.store.recall(search="C:\\t")),
            ["path C:\\temp"],
        )
        self.assertEqual(
            self.contents(self.store.recall(search="\\")),
            ["100%\\_done", "path C:\\temp"],
        )

    def test_a_search_made_only_of_special_characters_finds_exact_text(self):
        self.store.remember("notes", "100%\\_done")
        self.store.remember("notes", "100 percent done")

        self.assertEqual(
            self.contents(self.store.recall(search="100%\\_d")),
            ["100%\\_done"],
        )

    def test_a_search_with_no_special_characters_still_matches_as_before(self):
        self.store.remember("notes", "plain text here")

        self.assertEqual(
            self.contents(self.store.recall(search="text")),
            ["plain text here"],
        )

    def test_each_row_has_exactly_the_expected_fields(self):
        self.store.remember("notes", "shape")

        (row,) = self.store.recall()

        self.assertEqual(
            set(row),
            {"id", "category", "content", "created_at"},
        )


if __name__ == "__main__":
    unittest.main()
