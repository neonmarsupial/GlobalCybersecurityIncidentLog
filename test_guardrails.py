from pathlib import Path
import tempfile
import unittest

from update_log import (
    GuardrailError,
    allocate_unique_id,
    load_events_store,
    merge_events,
    normalize_url,
    parse_json_array,
    sanitize_text,
    validate_and_normalize_event,
)

RUN_DATE = "2026-12-21"
BATCH = [
    {
        "title": "CISA KEV Advisory",
        "link": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "pubDate": "Mon, 21 Dec 2026 10:00:00 GMT",
    },
    {
        "title": "BleepingComputer Report",
        "link": "https://www.bleepingcomputer.com/news/security/example/",
        "pubDate": "Mon, 21 Dec 2026 10:30:00 GMT",
    },
]


class GuardrailTests(unittest.TestCase):
    def _valid_event(self, **overrides):
        base = {
            "id": "2026-12-21-test-incident",
            "date": "2026-12-21",
            "datePrecision": "day",
            "title": "Test Incident",
            "category": "breach",
            "actor": "Unknown",
            "verified": False,
            "ai": False,
            "aiNotes": "",
            "summary": "Summary text.",
            "services": "Edge gateway",
            "duration": "Ongoing",
            "impact": "Limited",
            "addedOn": "2026-12-21",
            "updatedOn": None,
            "links": [{"label": "CISA", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"}],
        }
        base.update(overrides)
        return base

    def test_java_tab_script_rejected(self):
        url, err = normalize_url("java\tscript:alert(1)")
        self.assertIsNone(url)
        self.assertIsNotNone(err)

    def test_http_upgraded_to_https(self):
        url, err = normalize_url("http://www.cisa.gov/advisory")
        self.assertIsNone(err)
        self.assertEqual(url, "https://www.cisa.gov/advisory")

    def test_missing_category_rejected(self):
        ev = self._valid_event()
        ev.pop("category")
        with self.assertRaises(GuardrailError):
            validate_and_normalize_event(ev, RUN_DATE, set())

    def test_non_iso_date_rejected(self):
        with self.assertRaises(GuardrailError):
            validate_and_normalize_event(self._valid_event(date="Dec 11"), RUN_DATE, set())

    def test_duplicate_id_gets_unique_suffix(self):
        used = set()
        id1 = allocate_unique_id("2026-12-21", "Same Title", used)
        id2 = allocate_unique_id("2026-12-21", "Same Title", used)
        self.assertNotEqual(id1, id2)
        self.assertTrue(id2.endswith("-2"))

    def test_script_in_title_stripped(self):
        ev = validate_and_normalize_event(
            self._valid_event(title="<script>alert(1)</script>Edge Flaw"),
            RUN_DATE,
            set(),
        )
        self.assertNotIn("<script", ev["title"].lower())
        self.assertIn("Edge Flaw", ev["title"])

    def test_verified_string_ignored_by_policy(self):
        ev = validate_and_normalize_event(
            self._valid_event(
                verified="yes",
                links=[{"label": "BC", "url": "https://www.bleepingcomputer.com/news/security/example/"}],
            ),
            RUN_DATE,
            set(),
            enforce_allowlist=True,
        )
        self.assertIs(ev["verified"], False)

    def test_missing_events_file_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(GuardrailError):
                load_events_store(Path(tmp) / "events.json")

    def test_subdomain_spoof_and_userinfo_rejected(self):
        self.assertIsNone(normalize_url("https://cisa.gov.evil.com/alert")[0])
        self.assertIsNone(normalize_url("https://cisa.gov@evil.com/alert")[0])

    def test_img_onerror_stripped_from_summary(self):
        cleaned = sanitize_text('<img src=x onerror="alert(1)">Impact details', max_len=800)
        self.assertNotIn("onerror", cleaned.lower())
        self.assertNotIn("<img", cleaned.lower())
        self.assertIn("Impact details", cleaned)

    def test_hallucinated_link_ignored_and_missing_source_index_rejected(self):
        drafts = [
            {"title": "No Index", "date": "2026-12-21", "category": "breach", "ai": False, "aiNotes": ""},
            {
                "source_index": 0,
                "id": "1999-01-01-fake-id",
                "title": "Real Incident",
                "date": "2026-12-21",
                "category": "zeroday",
                "ai": True,
                "aiNotes": "AI-assisted exploitation",
                "links": [{"label": "Invented", "url": "https://www.bleepingcomputer.com/hallucinated-path"}],
            },
        ]
        merged, added = merge_events([], drafts, BATCH, RUN_DATE, enforce_allowlist=True)
        self.assertEqual(added, 1)
        self.assertEqual(merged[0]["links"][0]["url"], BATCH[0]["link"])
        self.assertTrue(merged[0]["id"].startswith("2026-12-21-"))

    def test_object_instead_of_array_rejected(self):
        with self.assertRaises(GuardrailError):
            parse_json_array('{"title": "not an array"}')


if __name__ == "__main__":
    unittest.main()
