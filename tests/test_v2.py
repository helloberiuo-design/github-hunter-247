"""Tests for GITHUB HUNTER 2.0 corrections: analysis, AI fallback, alert classes, discovery depth,
duplicate alerts, audit, secret handling and workflow files.

Run with: python -m unittest discover -s tests -v
"""
import io
import json
import os
import re
import tempfile
import unittest
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from hunter import ai_provider, reports
from hunter.analysis import build_alert, build_full_report
from hunter.analyzer import (
    analyze, analyze_texts, extract_features, extract_hardware, extract_install,
    paid_api_findings, parse_dependencies, parse_skill_md,
)
from hunter.database import upsert_repo
from hunter.discovery import discover, expand_query
from hunter.github_api import GitHubClient, GitHubError
from hunter.license_check import classify_license
from hunter.main import cmd_audit
from hunter.pipeline import SCHEMA_VERSION, needs_analysis, run_scan, should_notify
from hunter.scoring import score_repo

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime(2026, 12, 5, tzinfo=timezone.utc)
SETTINGS = {
    "min_stars": 0, "max_search_results_per_query": 2, "search_pages_per_query": 3,
    "max_search_calls_per_run": 150, "search_sleep_seconds": 0, "max_new_analyses_per_run": 20,
    "max_detail_files": 6, "refresh_days": 7, "readme_max_chars": 60000,
    "alert_thresholds": {"verified_free": 75, "restricted": None, "partially_paid": None,
                         "unverified": None, "paid": None},
    "hidden_gem_min_score": 70, "hidden_gem_max_stars": 500, "max_notifications_per_run": 5,
    "history_limit": 60, "ai": {"enabled": False},
}
GOOD_README = (
    "# Tool\n\n## Features\n- Fast local indexing\n- Works offline\n\n"
    "## Installation\n```\npip install good-tool\n```\n\n## Usage\nRun it.\n"
    "Requires Python 3.11+ and 8 GB RAM.\n" + "x" * 3000
)


def _item(full, stars=800, **extra):
    item = {
        "full_name": full, "html_url": f"https://github.com/{full}", "description": "Helpful API and CLI tool for developers automating tasks",
        "language": "Python", "topics": ["cli", "automation"], "stargazers_count": stars, "forks_count": 5,
        "open_issues_count": 3, "pushed_at": "2026-12-01T00:00:00Z", "size": 200, "archived": False,
        "fork": False, "default_branch": "main",
    }
    item.update(extra)
    return item


class FakeClient:
    def __init__(self, pages=None, spdx="MIT", readme=GOOD_README, tree=None, files=None):
        self.pages = pages or {}           # query string -> list of pages (list of lists)
        self.spdx, self.readme_text = spdx, readme
        self.tree = tree or []
        self.files = files or {}
        self.page_requests = []
        self.file_requests = []

    def search_repositories(self, q, sort="stars", per_page=50, page=1):
        self.page_requests.append((q, page))
        pages = self.pages.get(q.split(" archived:")[0], [])
        return pages[page - 1] if page - 1 < len(pages) else []

    def license(self, full):
        return self.spdx

    def readme(self, full, max_chars=60000):
        return self.readme_text

    def tree_paths(self, full, branch="main"):
        return self.tree

    def file(self, full, path, max_chars=60000):
        self.file_requests.append(path)
        return self.files.get(path, "")

    def tree_info(self, full, branch="main"):
        return {"paths": self.tree, "truncated": False, "available": True}

    def root_listing(self, full, branch="main"):
        return []


# ---------- 1. License classification: freedom separated from cost ----------

class LicenseCorrectionTests(unittest.TestCase):
    def test_non_commercial_is_never_called_open_source(self):
        for spdx in ("CC-BY-NC-4.0", "CC-BY-NC-SA-4.0"):
            r = classify_license(spdx)
            self.assertNotIn("open-source", r["freedom_label"].lower().replace("not open-source", ""))
            self.assertEqual(r["alert_class"], "restricted")

    def test_source_available_is_unverified(self):
        r = classify_license("Some-Custom-License")
        self.assertEqual(r["freedom"], "source_available")
        self.assertEqual(r["alert_class"], "unverified")
        self.assertFalse(r["fully_free"])

    def test_partially_paid_repo_not_presented_as_fully_free(self):
        r = classify_license("Apache-2.0", "You need a paid subscription to use the hosted API.")
        self.assertEqual(r["alert_class"], "partially_paid")
        self.assertFalse(r["fully_free"])

    def test_cost_is_independent_of_freedom(self):
        r = classify_license("MIT", "Requires an OpenAI API key.")
        self.assertEqual(r["freedom"], "open_source")
        self.assertEqual(r["cost"], "key_required_cost_unstated")
        self.assertIn("API key", r["cost_label"])

    def test_only_verified_free_is_fully_free(self):
        self.assertTrue(classify_license("MIT")["fully_free"])
        self.assertFalse(classify_license("GPL-3.0")["fully_free"])


# ---------- 2. Discovery depth ----------

class DiscoveryTests(unittest.TestCase):
    def test_expand_since_placeholder(self):
        self.assertEqual(expand_query("x created:>{since:30}", NOW), "x created:>2026-11-05")

    def test_pagination_fetches_until_short_page(self):
        full_page = [_item(f"o/r{i}") for i in range(2)]   # per_page is 2 in SETTINGS
        short = [_item("o/last")]
        client = FakeClient(pages={"q": [full_page, short]})
        found, calls = discover(client, [{"category": "C", "q": "q"}], SETTINGS, lambda s: None, NOW)
        self.assertEqual(calls, 2)
        self.assertIn("o/last", found)
        self.assertEqual([p for _, p in client.page_requests], [1, 2])

    def test_search_budget_is_enforced(self):
        settings = dict(SETTINGS, max_search_calls_per_run=1)
        full_page = [_item("o/a"), _item("o/b")]
        client = FakeClient(pages={"q": [full_page, full_page, full_page]})
        _, calls = discover(client, [{"category": "C", "q": "q"}, {"category": "D", "q": "q"}],
                            settings, lambda s: None, NOW)
        self.assertEqual(calls, 1)

    def test_zero_star_projects_allowed_when_described(self):
        found, _ = discover(FakeClient(pages={"q": [[_item("o/new", stars=0)]]}),
                            [{"category": "C", "q": "q"}], SETTINGS, lambda s: None, NOW)
        self.assertIn("o/new", found)

    def test_zero_star_undescribed_projects_skipped(self):
        bare = _item("o/bare", stars=0, description="", topics=[])
        found, _ = discover(FakeClient(pages={"q": [[bare]]}), [{"category": "C", "q": "q"}],
                            SETTINGS, lambda s: None, NOW)
        self.assertEqual(found, {})

    def test_new_project_queries_present_in_config(self):
        queries = json.loads((ROOT / "config/queries.json").read_text(encoding="utf-8"))["queries"]
        self.assertTrue(any("{since:" in q["q"] for q in queries))
        self.assertTrue(any("stars:0.." in q["q"] for q in queries))


# ---------- 3. Repository analysis engine ----------

class AnalyzerTests(unittest.TestCase):
    def test_features_from_features_section(self):
        self.assertEqual(extract_features(GOOD_README), ["Fast local indexing", "Works offline"])

    def test_install_commands_extracted_from_install_section(self):
        self.assertIn("pip install good-tool", extract_install(GOOD_README))

    def test_hardware_and_versions_are_documented_facts_only(self):
        hw = extract_hardware(GOOD_README)
        self.assertTrue(any("8 GB" in n for n in hw["notes"]))
        self.assertIn("Python 3.11+", hw["versions"])

    def test_paid_api_required_vs_mentioned(self):
        readme = "Works with Anthropic models.\nRequires an OpenAI API key to run.\n"
        found = paid_api_findings(readme)
        self.assertIn("OpenAI", found["required_heuristic"])
        self.assertNotIn("Anthropic", found["required_heuristic"])
        self.assertIn("Anthropic", found["mentioned"])

    def test_dependencies_from_requirements_and_package_json(self):
        deps, notes = parse_dependencies({
            "requirements.txt": "requests>=2\n# comment\nrich\n",
            "package.json": json.dumps({"dependencies": {"express": "^4"}, "devDependencies": {"jest": "^29"}}),
        })
        self.assertEqual(deps, ["express", "jest", "requests", "rich"])
        self.assertEqual(notes, [])

    def test_broken_package_json_is_noted_not_fatal(self):
        _, notes = parse_dependencies({"package.json": "{not json"})
        self.assertTrue(any("could not be parsed" in n for n in notes))

    def test_skill_md_frontmatter_parsed(self):
        skill = parse_skill_md("---\nname: pdf-helper\ndescription: Reads PDFs\n---\n# body")
        self.assertEqual(skill["name"], "pdf-helper")
        self.assertEqual(skill["description"], "Reads PDFs")

    def test_undocumented_items_are_listed_not_invented(self):
        result = analyze_texts(_item("o/r"), "# Bare\nNothing here.", [], {})
        self.assertEqual(result["features"], [])
        self.assertIn("install commands", result["not_documented"])
        self.assertIn("dependency list", result["not_documented"])

    def test_analyze_reads_skill_and_manifest_within_limit(self):
        tree = ["SKILL.md", "requirements.txt", "src/a.py", "tests/test_a.py"] + [f"pkg/m{i}/setup.py" for i in range(10)]
        client = FakeClient(tree=tree, files={"SKILL.md": "---\nname: s\n---\n",
                                              "requirements.txt": "rich\n"})
        result = analyze(client, _item("o/r"), GOOD_README, dict(SETTINGS, max_detail_files=3))
        self.assertLessEqual(len(client.file_requests), 3)
        self.assertEqual(client.file_requests[0], "SKILL.md")
        self.assertEqual(result["claude_skill"]["name"], "s")
        self.assertTrue(result["structure"]["has_tests"])


# ---------- 4. Optional AI provider ----------

# AI provider tests: see tests/test_regression_v21.py (grounded-output API)


# ---------- 5. Alert filtering, thresholds and duplicate prevention ----------

class AlertTests(unittest.TestCase):
    def _rec(self, alert_class, score, tier="Advanced", **extra):
        rec = {
            "full_name": "o/r", "url": "https://github.com/o/r", "categories": ["Coding and Programming Tools"],
            "description": "A tool", "stars": 10, "forks": 1, "last_push": "2026-12-01T00:00:00Z",
            "score": score, "tier": tier, "alert_class": alert_class, "schema_version": SCHEMA_VERSION,
            "license": classify_license("MIT" if alert_class == "verified_free" else "GPL-3.0"),
            "analysis": {}, "missing_evidence": [], "analysis_source": "deterministic",
        }
        rec.update(extra)
        return rec

    def test_verified_free_alerts_above_threshold(self):
        self.assertTrue(should_notify(self._rec("verified_free", 80), SETTINGS))

    def test_verified_free_below_threshold_does_not_alert(self):
        self.assertFalse(should_notify(self._rec("verified_free", 60), SETTINGS))

    def test_restricted_never_alerts_under_default_thresholds(self):
        self.assertFalse(should_notify(self._rec("restricted", 99), SETTINGS))

    def test_threshold_can_be_configured_per_class(self):
        settings = dict(SETTINGS, alert_thresholds=dict(SETTINGS["alert_thresholds"], restricted=85))
        self.assertTrue(should_notify(self._rec("restricted", 90), settings))
        self.assertFalse(should_notify(self._rec("restricted", 80), settings))

    def test_hidden_gem_uses_lower_threshold(self):
        self.assertTrue(should_notify(self._rec("verified_free", 71, tier="Hidden gem"), SETTINGS))

    def test_alert_header_shows_class_not_plain_free(self):
        text = build_alert(self._rec("restricted", 90))
        self.assertIn("RESTRICTED", text)
        self.assertNotIn("VERIFIED FREE", text)

    def test_alert_says_ai_did_not_run_when_it_did_not(self):
        self.assertIn("nahi chala", build_alert(self._rec("verified_free", 80)))

    def test_full_report_has_sections_and_no_invented_features(self):
        text = build_full_report(self._rec("verified_free", 80, analysis={"not_documented": ["feature list"],
                                                                         "features": [], "install_commands": []}))
        self.assertIn("## 5. Important features", text)
        self.assertIn("documented nahi", text)

    def test_delivered_repo_never_alerted_again_even_if_score_changes(self):
        rec = self._rec("verified_free", 80, notified_at="2026-12-01T00:00:00Z")
        self.assertFalse(should_notify(rec, SETTINGS))

    def test_repo_stops_retrying_after_three_failed_deliveries(self):
        self.assertFalse(should_notify(self._rec("verified_free", 80, notify_attempts=3), SETTINGS))

    def test_old_schema_records_are_reanalyzed_not_alerted(self):
        rec = self._rec("verified_free", 80, schema_version=1)
        self.assertFalse(should_notify(rec, SETTINGS))
        self.assertTrue(needs_analysis(rec, 7, NOW))

    def test_duplicate_alerts_prevented_across_two_scans(self):
        client = FakeClient(pages={"q": [[_item("o/dup", stars=40)]]})
        db = {"repos": {}}
        sent = []
        for _ in range(2):
            run_scan(client, db, SETTINGS, [{"category": "C", "q": "q"}],
                     lambda t: sent.append(t) or True, lambda s: None, NOW)
        self.assertEqual(len(sent), 1)


# ---------- 6. Reports, audit and workflows ----------

class ReportAndAuditTests(unittest.TestCase):
    def test_daily_summary_groups_by_class(self):
        db = {"repos": {
            "o/a": {"full_name": "o/a", "first_seen": "2026-12-05T01:00:00Z", "score": 80,
                    "alert_class": "verified_free", "tier": "Essential", "url": "u", "categories": []},
            "o/b": {"full_name": "o/b", "first_seen": "2026-12-05T02:00:00Z", "score": 70,
                    "alert_class": "unverified", "tier": "Advanced", "url": "v", "categories": []},
        }}
        text, data = reports.build_daily(db, NOW)
        self.assertLess(text.index("VERIFIED FREE"), text.index("UNVERIFIED"))
        self.assertEqual(data["new_count"], 2)

    def test_audit_never_prints_secret_values(self):
        secret = "SUPER-SECRET-VALUE-123"
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": secret, "TELEGRAM_BOT_TOKEN": secret,
                                             "AI_API_KEY": secret}), \
                mock.patch.object(reports, "REPORTS", Path(tmp)), \
                mock.patch("builtins.print") as printed:
            cmd_audit(dict(SETTINGS))
            printed_text = "\n".join(str(c.args[0]) for c in printed.call_args_list)
            written = "\n".join(p.read_text(encoding="utf-8") for p in Path(tmp).glob("audit-*.md"))
        self.assertNotIn(secret, printed_text)
        self.assertNotIn(secret, written)
        self.assertIn("GITHUB_TOKEN present: True", printed_text)


class WorkflowTests(unittest.TestCase):
    FILES = {"scan": "scan.yml", "daily": "daily.yml", "weekly": "weekly.yml", "audit": "audit.yml"}

    def _text(self, name):
        return (ROOT / ".github/workflows" / self.FILES[name]).read_text(encoding="utf-8")

    def test_all_four_workflows_exist_and_run_the_right_command(self):
        for name, cmd in (("scan", "scan"), ("daily", "daily"), ("weekly", "weekly"), ("audit", "audit")):
            self.assertIn(f"python -m hunter {cmd}", self._text(name), name)

    def test_schedules_match_spec(self):
        self.assertIn('cron: "17 */2 * * *"', self._text("scan"))
        self.assertIn('cron: "30 2 * * *"', self._text("daily"))
        self.assertIn('cron: "0 3 * * 0"', self._text("weekly"))

    def test_audit_is_manual_only(self):
        self.assertNotIn("schedule:", self._text("audit"))
        self.assertIn("workflow_dispatch", self._text("audit"))

    def test_every_workflow_shares_the_db_concurrency_group(self):
        for name in self.FILES:
            self.assertIn("group: github-hunter-db", self._text(name), name)

    def test_yaml_parses_when_pyyaml_is_available(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed in this environment")
        for name in self.FILES:
            data = yaml.safe_load(self._text(name))
            self.assertIn("jobs", data, name)
            self.assertTrue(data["jobs"], name)


class SecretHygieneTests(unittest.TestCase):
    PATTERNS = [
        re.compile(r"ghp_[A-Za-z0-9]{20,}"),
        re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
        re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{30,}\b"),
        re.compile(r"sk-[A-Za-z0-9]{20,}"),
    ]

    def test_no_hardcoded_tokens_in_project_files(self):
        hits = []
        for path in ROOT.rglob("*"):
            if not path.is_file() or ".git" in path.parts or path.suffix not in {".py", ".yml", ".json", ".md"}:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for pattern in self.PATTERNS:
                if pattern.search(text):
                    hits.append(str(path.relative_to(ROOT)))
        self.assertEqual(hits, [])

    def test_token_never_in_request_logs_or_errors(self):
        def opener(req, timeout=None):
            raise urllib.error.HTTPError(req.full_url, 500, "x", {}, io.BytesIO(b""))
        client = GitHubClient(token="ghp_EXAMPLETOKENVALUE", opener=opener, sleep=lambda s: None, max_retries=0)
        from hunter.github_api import GitHubError as GE
        with self.assertRaises(GE) as ctx:
            client.get("/x")
        self.assertNotIn("ghp_EXAMPLE", str(ctx.exception))

    def test_workflows_only_reference_secrets_by_name(self):
        for path in (ROOT / ".github/workflows").glob("*.yml"):
            for m in re.finditer(r"\$\{\{\s*secrets\.(\w+)\s*\}\}", path.read_text(encoding="utf-8")):
                self.assertIn(m.group(1), {"GITHUB_TOKEN", "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID",
                                           "AI_BASE_URL", "AI_API_KEY", "AI_MODEL"})


class ScanHealthTests(unittest.TestCase):
    """A scan where every search fails must not look healthy."""

    class AllFail(FakeClient):
        def search_repositories(self, *a, **k):
            raise GitHubError("HTTP 403 on /search/repositories")

    def test_all_searches_failing_marks_run_unhealthy(self):
        stats = run_scan(self.AllFail(), {"repos": {}}, SETTINGS,
                         [{"category": "C", "q": "q"}], lambda t: None, lambda s: None, NOW)
        self.assertTrue(stats["all_searches_failed"])
        self.assertEqual(stats["analyzed"], 0)

    def test_partial_search_failure_with_results_is_healthy(self):
        class OneFails(FakeClient):
            def search_repositories(self, q, *a, **k):
                if q.startswith("bad"):
                    raise GitHubError("HTTP 500")
                return [_item("o/ok")]
        queries = [{"category": "C", "q": "bad"}, {"category": "C", "q": "good"}]
        stats = run_scan(OneFails(), {"repos": {}}, SETTINGS, queries, lambda t: None, lambda s: None, NOW)
        self.assertFalse(stats["all_searches_failed"])
        self.assertEqual(stats["candidates"], 1)


if __name__ == "__main__":
    unittest.main()
