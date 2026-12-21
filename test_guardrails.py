import email.message
import importlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import urllib.error

import update_log
from update_log import (
    GuardrailError,
    allocate_unique_id,
    atomic_write_json,
    call_gemini_and_parse,
    load_events_store,
    merge_events,
    normalize_url,
    parse_json_array,
    sanitize_text,
    select_candidates,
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


def _http_error(code):
    return urllib.error.HTTPError("https://example.test", code, "err", email.message.Message(), io.BytesIO(b""))


class PipelineBehaviorTests(unittest.TestCase):
    def _event(self, **overrides):
        base = GuardrailTests()._valid_event()
        base.update(overrides)
        return base

    # ---- ids -------------------------------------------------------------
    def test_stored_ids_survive_reload_for_colliding_titles(self):
        a = self._event(id="2026-12-21-test-incident-2")
        b = self._event(id="2026-12-21-test-incident")
        used = set()
        out = [validate_and_normalize_event(e, RUN_DATE, used) for e in (a, b)]
        self.assertEqual([e["id"] for e in out], ["2026-12-21-test-incident-2", "2026-12-21-test-incident"])

    # ---- FORCE_DAYS / candidate selection -------------------------------
    def test_select_candidates_forced_first_deduped_and_limited(self):
        items = [
            {"title": "new", "link": "https://www.cisa.gov/new", "pubDate": "Mon, 21 Dec 2026 10:00:00 GMT"},
            {"title": "old-forced", "link": "https://www.cisa.gov/old", "pubDate": "Sat, 19 Dec 2026 10:00:00 GMT"},
            {"title": "old-forced-dup", "link": "https://www.cisa.gov/old", "pubDate": "Sat, 19 Dec 2026 10:00:00 GMT"},
            {"title": "old-unforced", "link": "https://www.cisa.gov/skip", "pubDate": "Fri, 18 Dec 2026 10:00:00 GMT"},
        ]
        seen = {"https://www.cisa.gov/old", "https://www.cisa.gov/skip"}
        cands, forced = select_candidates(items, seen, {("2026-12", 19)})
        self.assertEqual(forced, 1)
        self.assertEqual([c["title"] for c in cands], ["old-forced", "new"])
        limited, _ = select_candidates(items, seen, {("2026-12", 19)}, limit=1)
        self.assertEqual([c["title"] for c in limited], ["old-forced"])

    def test_forced_item_already_in_store_is_counted_not_silent(self):
        existing = [self._event(links=[{"label": "BC", "url": BATCH[1]["link"]}])]
        draft = {
            "source_index": 1, "title": "Different Title", "date": "2026-12-21",
            "category": "breach", "ai": False, "aiNotes": "",
        }
        report = {}
        merged, added = merge_events(existing, [draft], BATCH, RUN_DATE, True, report=report)
        self.assertEqual(added, 0)
        self.assertEqual(report["dup"], 1)
        self.assertEqual(len(merged), 1)

    def test_rejected_draft_is_reported_so_it_stays_unseen(self):
        draft = {
            "source_index": 1, "title": "AI Thing", "date": "2026-12-21",
            "category": "breach", "ai": True, "aiNotes": "",
        }
        report = {}
        _, added = merge_events([], [draft], BATCH, RUN_DATE, True, report=report)
        self.assertEqual(added, 0)
        self.assertIn(1, report["rejected_idx"])

    # ---- Gemini failure handling ----------------------------------------
    def test_model_fallback_on_404_then_success(self):
        def fake_post(model, prompt, key):
            if model == update_log.MODEL_CHAIN[0]:
                raise _http_error(404)
            return "[]"
        with mock.patch.object(update_log, "_post_generate", side_effect=fake_post), \
             mock.patch.object(update_log.time, "sleep"):
            drafts, model = call_gemini_and_parse("p", "k", update_log.time.monotonic() + 60)
        self.assertEqual(drafts, [])
        self.assertEqual(model, update_log.MODEL_CHAIN[1])

    def test_all_models_failing_raises(self):
        responses = {
            update_log.MODEL_CHAIN[0]: _http_error(503),
            update_log.MODEL_CHAIN[1]: "not json at all",
        }
        def fake_post(model, prompt, key):
            r = responses[model]
            if isinstance(r, Exception):
                raise r
            return r
        with mock.patch.object(update_log, "_post_generate", side_effect=fake_post), \
             mock.patch.object(update_log.time, "sleep"):
            with self.assertRaises(RuntimeError):
                call_gemini_and_parse("p", "k", update_log.time.monotonic() + 60)

    # ---- state safety ----------------------------------------------------
    def _store(self, tmp):
        events = Path(tmp) / "events.json"
        seen = Path(tmp) / "seen_urls.json"
        events.write_text(json.dumps({"schemaVersion": 1, "lastUpdated": RUN_DATE, "events": [self._event()]}), encoding="utf-8")
        seen.write_text("[]", encoding="utf-8")
        return events, seen

    def test_total_gemini_failure_leaves_state_byte_identical(self):
        with tempfile.TemporaryDirectory() as tmp:
            events, seen = self._store(tmp)
            before = (events.read_bytes(), seen.read_bytes())
            with mock.patch.dict(os.environ, {"GEMINI_API_KEY": "x", "FORCE_DAYS": ""}), \
                 mock.patch.object(update_log, "EVENTS_FILE", events), \
                 mock.patch.object(update_log, "SEEN_FILE", seen), \
                 mock.patch.object(update_log, "fetch_recent_items", return_value=list(BATCH)), \
                 mock.patch.object(update_log, "call_gemini_and_parse", side_effect=RuntimeError("boom")):
                with self.assertRaises(RuntimeError):
                    update_log.main()
            self.assertEqual(before, (events.read_bytes(), seen.read_bytes()))

    def test_partial_failure_marks_only_completed_chunk_seen(self):
        with tempfile.TemporaryDirectory() as tmp:
            events, seen = self._store(tmp)
            before_events = events.read_bytes()
            with mock.patch.dict(os.environ, {"GEMINI_API_KEY": "x", "FORCE_DAYS": ""}), \
                 mock.patch.object(update_log, "EVENTS_FILE", events), \
                 mock.patch.object(update_log, "SEEN_FILE", seen), \
                 mock.patch.object(update_log, "BATCH_SIZE", 1), \
                 mock.patch.object(update_log, "fetch_recent_items", return_value=list(BATCH)), \
                 mock.patch.object(update_log, "call_gemini_and_parse", side_effect=[([], "m"), RuntimeError("boom")]):
                update_log.main()
            self.assertEqual(json.loads(seen.read_text()), [BATCH[0]["link"]])
            self.assertEqual(events.read_bytes(), before_events)

    def test_empty_model_chain_env_falls_back_to_default(self):
        try:
            for value in ("", "  ,  "):
                with mock.patch.dict(os.environ, {"GEMINI_MODEL_CHAIN": value}):
                    importlib.reload(update_log)
                    self.assertEqual(update_log.MODEL_CHAIN, update_log.DEFAULT_MODEL_CHAIN.split(","))
            with mock.patch.dict(os.environ, {"GEMINI_MODEL_CHAIN": "a, b ,a"}):
                importlib.reload(update_log)
                self.assertEqual(update_log.MODEL_CHAIN, ["a", "b"])
        finally:
            importlib.reload(update_log)

    def test_default_chain_has_no_retired_2_5_models(self):
        self.assertFalse([m for m in update_log.DEFAULT_MODEL_CHAIN.split(",") if "2.5" in m])

    def test_atomic_write_leaves_no_temp_file_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "events.json"
            with mock.patch.object(update_log.os, "replace", side_effect=OSError("disk")):
                with self.assertRaises(OSError):
                    atomic_write_json(target, {"a": 1})
            self.assertEqual(os.listdir(tmp), [])


if __name__ == "__main__":
    unittest.main()
