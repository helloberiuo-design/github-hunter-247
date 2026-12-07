"""Offline core tests: no network, no real tokens.

Run with: python -m unittest discover -s tests -v
"""
import io
import tempfile
import time
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path

from hunter.analysis import build_alert
from hunter.database import save_db, load_db, upsert_repo
from hunter.discovery import discover, expand_query
from hunter.github_api import GitHubClient, GitHubError, RateLimited
from hunter.license_check import classify_license
from hunter.notify import Notifier, chunk_text, send_message
from hunter.pipeline import SCHEMA_VERSION, needs_analysis, run_scan
from hunter.scoring import score_repo, tier_for

NOW = datetime(2026, 12, 5, tzinfo=timezone.utc)
SETTINGS = {
    "min_stars": 0, "max_search_results_per_query": 50, "search_pages_per_query": 2,
    "max_search_calls_per_run": 150, "search_sleep_seconds": 0, "max_new_analyses_per_run": 20,
    "max_detail_files": 6, "refresh_days": 7, "readme_max_chars": 60000,
    "alert_thresholds": {"verified_free": 75, "restricted": None, "partially_paid": None,
                         "unverified": None, "paid": None},
    "hidden_gem_min_score": 70, "hidden_gem_max_stars": 500, "max_notifications_per_run": 5,
    "history_limit": 60, "ai": {"enabled": False},
}
README = "# Tool\n\n## Installation\nRun pip install.\n\n## Usage\nRun it.\n" + "x" * 3000


def _item(full, stars=800, pushed_days_ago=5, **extra):
    pushed = (NOW - timedelta(days=pushed_days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
    item = {
        "full_name": full, "html_url": f"https://github.com/{full}",
        "description": "A useful tool for automating developer tasks with an API",
        "language": "Python", "topics": ["mcp", "automation", "cli"], "stargazers_count": stars,
        "forks_count": 40, "open_issues_count": 10, "pushed_at": pushed, "size": 300,
        "archived": False, "fork": False, "default_branch": "main",
    }
    item.update(extra)
    return item


class FakeClient:
    """Stands in for GitHubClient. Returns the given items on page 1 only."""

    def __init__(self, items, spdx="MIT", readme=README, tree=None, files=None):
        self.items, self.spdx, self.readme_text = items, spdx, readme
        self.tree = tree or []
        self.files = files or {}
        self.search_calls = 0

    def search_repositories(self, q, sort="stars", per_page=50, page=1):
        self.search_calls += 1
        return self.items if page == 1 else []

    def license(self, full):
        return self.spdx

    def readme(self, full, max_chars=60000):
        return self.readme_text

    def tree_paths(self, full, branch="main"):
        return self.tree

    def file(self, full, path, max_chars=60000):
        return self.files.get(path, "")

    def tree_info(self, full, branch="main"):
        return {"paths": self.tree, "truncated": False, "available": True}

    def root_listing(self, full, branch="main"):
        return []


class LicenseTests(unittest.TestCase):
    def test_permissive_is_verified_free(self):
        r = classify_license("MIT")
        self.assertEqual((r["letter"], r["alert_class"], r["fully_free"]), ("A", "verified_free", True))

    def test_copyleft_is_restricted_not_verified_free(self):
        r = classify_license("GPL-3.0")
        self.assertEqual(r["letter"], "B")
        self.assertEqual(r["alert_class"], "restricted")
        self.assertFalse(r["fully_free"])

    def test_missing_license_is_unverified_never_free(self):
        r = classify_license(None)
        self.assertEqual((r["letter"], r["alert_class"]), ("C", "unverified"))
        self.assertFalse(r["fully_free"])

    def test_noassertion_is_unverified(self):
        self.assertEqual(classify_license("NOASSERTION")["alert_class"], "unverified")

    def test_non_commercial_spdx_is_not_open_source(self):
        r = classify_license("CC-BY-NC-4.0")
        self.assertEqual(r["freedom"], "non_commercial")
        self.assertEqual(r["alert_class"], "restricted")
        self.assertIn("NOT open-source", r["freedom_label"])
        self.assertFalse(r["fully_free"])

    def test_non_commercial_text_on_unlicensed_repo(self):
        r = classify_license("NOASSERTION", "This project is for personal use only.")
        self.assertEqual(r["freedom"], "non_commercial")
        self.assertFalse(r["fully_free"])

    def test_non_commercial_text_does_not_override_mit(self):
        # An MIT license is explicit; a stray phrase in the README does not change the SPDX result.
        self.assertEqual(classify_license("MIT", "Not for commercial use")["freedom"], "open_source")

    def test_api_key_requirement_is_partially_paid_not_free(self):
        r = classify_license("MIT", "This tool requires an API key from a paid provider.")
        self.assertEqual((r["letter"], r["alert_class"], r["fully_free"]), ("D", "partially_paid", False))
        self.assertEqual(r["cost"], "paid_usage")

    def test_purchase_wording_is_paid(self):
        r = classify_license("MIT", "A license key is required to use this tool.")
        self.assertEqual((r["letter"], r["alert_class"]), ("E", "paid"))

    def test_freedom_and_cost_are_reported_separately(self):
        r = classify_license("MIT", "Requires an OpenAI API key.")
        self.assertEqual(r["freedom"], "open_source")
        self.assertEqual(r["cost"], "key_required_cost_unstated")


class ScoringTests(unittest.TestCase):
    def test_total_never_exceeds_100(self):
        big = _item("a/b", stars=10**6, forks_count=10**5, size=10**6, topics=["a", "b", "c", "d", "e"])
        big["description"] = "x" * 100
        result = score_repo(big, README * 10 + "\n## Usage\n" + "api cli docker python mcp sdk plugin",
                            classify_license("MIT"), NOW)
        self.assertLessEqual(result["total"], 100)

    def test_archived_is_capped(self):
        self.assertLessEqual(score_repo(_item("a/b", archived=True), README, classify_license("MIT"), NOW)["total"], 40)

    def test_documented_repo_beats_star_only_repo(self):
        lic = classify_license("MIT")
        starry = _item("a/popular", stars=50000, pushed_days_ago=900, description="", topics=[])
        documented = _item("a/gem", stars=40, pushed_days_ago=3)
        self.assertGreater(score_repo(documented, README, lic, NOW)["total"],
                           score_repo(starry, "", lic, NOW)["total"])

    def test_tiers(self):
        self.assertEqual(tier_for(90, 10, "E"), "Not recommended")
        self.assertEqual(tier_for(85, 9000, "A"), "Essential")
        self.assertEqual(tier_for(75, 120, "A"), "Hidden gem")
        self.assertEqual(tier_for(75, 9000, "A"), "Advanced")
        self.assertEqual(tier_for(50, 9000, "A"), "Experimental")


class DatabaseTests(unittest.TestCase):
    def test_upsert_keeps_notification_state_and_merges_categories(self):
        db = {"repos": {}}
        _, is_new = upsert_repo(db, "a/b", {"stars": 5, "categories_add": ["MCP"]})
        self.assertTrue(is_new)
        db["repos"]["a/b"]["notified_at"] = "2026-12-01T00:00:00Z"
        rec, is_new2 = upsert_repo(db, "a/b", {"stars": 9, "categories_add": ["Claude Skills", "MCP"]})
        self.assertFalse(is_new2)
        self.assertEqual(rec["notified_at"], "2026-12-01T00:00:00Z")
        self.assertEqual(rec["categories"], ["MCP", "Claude Skills"])

    def test_history_one_entry_per_day(self):
        db = {"repos": {}}
        upsert_repo(db, "a/b", {"stars": 5})
        upsert_repo(db, "a/b", {"stars": 7})
        self.assertEqual(len(db["repos"]["a/b"]["history"]), 1)
        self.assertEqual(db["repos"]["a/b"]["history"][0]["stars"], 7)

    def test_atomic_save_and_load_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "repos.json"
            db = {"version": 1, "updated_at": None, "repos": {}}
            upsert_repo(db, "a/b", {"stars": 1})
            save_db(db, path)
            self.assertEqual(load_db(path)["repos"]["a/b"]["stars"], 1)


class NotifyTests(unittest.TestCase):
    def test_chunks_respect_limit(self):
        chunks = chunk_text("\n\n".join(["para " * 200] * 10), limit=500)
        self.assertTrue(all(len(c) <= 500 for c in chunks))
        self.assertGreater(len(chunks), 1)

    def test_http_error_returns_false_and_does_not_leak_token(self):
        def opener(req, timeout=None):
            raise urllib.error.HTTPError(req.full_url, 400, "Bad Request", {}, io.BytesIO(b""))
        ok, reason = send_message("hi", "SECRET123", "42", opener=opener, sleep=lambda s: None)
        self.assertFalse(ok)
        self.assertIn("400", reason)
        self.assertNotIn("SECRET123", reason)

    def test_retries_on_500_then_succeeds(self):
        calls = {"n": 0}

        class Resp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): return b'{"ok": true}'

        def opener(req, timeout=None):
            calls["n"] += 1
            if calls["n"] == 1:
                raise urllib.error.HTTPError(req.full_url, 500, "err", {}, io.BytesIO(b""))
            return Resp()

        ok, _reason = send_message("hi", "t", "1", opener=opener, sleep=lambda s: None)
        self.assertTrue(ok)
        self.assertEqual(calls["n"], 2)

    def test_unconfigured_notifier_writes_outbox(self):
        with tempfile.TemporaryDirectory() as tmp:
            outbox = Path(tmp) / "outbox.txt"
            self.assertIsNone(Notifier(None, None, outbox=outbox).send("hello"))
            self.assertIn("hello", outbox.read_text(encoding="utf-8"))


class GitHubClientTests(unittest.TestCase):
    def test_rate_limit_waits_then_retries(self):
        reset = str(int(time.time()) + 2)
        responses = [urllib.error.HTTPError("u", 403, "limit",
                                            {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset},
                                            io.BytesIO(b""))]
        sleeps = []

        class Resp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            headers = {}
            def read(self): return b'{"items": []}'

        def opener(req, timeout=None):
            if responses:
                raise responses.pop()
            return Resp()

        client = GitHubClient(opener=opener, sleep=sleeps.append)
        self.assertEqual(client.search_repositories("q"), [])
        self.assertEqual(len(sleeps), 1)

    def test_long_rate_limit_raises_rate_limited(self):
        far = str(int(time.time()) + 10_000)

        def opener(req, timeout=None):
            raise urllib.error.HTTPError("u", 403, "limit",
                                         {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": far}, io.BytesIO(b""))
        with self.assertRaises(RateLimited):
            GitHubClient(opener=opener, sleep=lambda s: None).get("/search/repositories")

    def test_404_returns_none(self):
        def opener(req, timeout=None):
            raise urllib.error.HTTPError("u", 404, "nf", {}, io.BytesIO(b""))
        self.assertIsNone(GitHubClient(opener=opener, sleep=lambda s: None).license("a/b"))

    def test_403_without_rate_limit_is_error(self):
        def opener(req, timeout=None):
            raise urllib.error.HTTPError("u", 403, "forbidden", {}, io.BytesIO(b""))
        with self.assertRaises(GitHubError):
            GitHubClient(opener=opener, sleep=lambda s: None).get("/x")


class PipelineTests(unittest.TestCase):
    QUERIES = [{"category": "MCP Servers and MCP Tools", "q": "mcp", "sort": "updated"}]

    def test_scan_twice_analyzes_once_and_alerts_once(self):
        db = {"version": 1, "repos": {}}
        client = FakeClient([_item("A/Gem", stars=40)], tree=["README.md"])
        sent = []

        def notifier(text):
            sent.append(text)
            return True

        first = run_scan(client, db, SETTINGS, self.QUERIES, notifier, lambda s: None, now=NOW)
        second = run_scan(client, db, SETTINGS, self.QUERIES, notifier, lambda s: None, now=NOW)
        self.assertEqual(first["analyzed"], 1)
        self.assertEqual(second["analyzed"], 0)
        self.assertEqual(len(sent), 1, "same repo must never be alerted twice")
        self.assertIsNotNone(db["repos"]["a/gem"]["notified_at"])

    def test_failed_delivery_increments_attempts_only(self):
        db = {"version": 1, "repos": {}}
        run_scan(FakeClient([_item("a/gem", stars=40)]), db, SETTINGS, self.QUERIES, lambda t: False,
                 lambda s: None, now=NOW)
        rec = db["repos"]["a/gem"]
        self.assertIsNone(rec["notified_at"])
        self.assertEqual(rec["notify_attempts"], 1)

    def test_rate_limit_during_discovery_returns_cleanly(self):
        class Limited(FakeClient):
            def search_repositories(self, *a, **k):
                raise RateLimited("limit")
        stats = run_scan(Limited([]), {"repos": {}}, SETTINGS, self.QUERIES, lambda t: None, lambda s: None, now=NOW)
        self.assertTrue(stats["rate_limited"])

    def test_discovery_dedupes_case_insensitively_and_filters(self):
        items = [_item("A/One"), _item("a/one"), _item("a/fork", fork=True),
                 _item("a/archived", archived=True), _item("a/empty", stars=0, description="", topics=[])]
        found, calls = discover(FakeClient(items), [{"category": "A", "q": "a"}, {"category": "B", "q": "b"}],
                                SETTINGS, lambda s: None)
        self.assertEqual(list(found), ["a/one"])
        self.assertEqual(found["a/one"]["categories"], ["A", "B"])


if __name__ == "__main__":
    unittest.main()
