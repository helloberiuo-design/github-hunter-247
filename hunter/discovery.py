"""Run every configured search query (with pagination) and merge results into unique candidates.

- Pagination: up to settings.search_pages_per_query pages per query (GitHub caps search at 1000 results).
- Budget: at most settings.max_search_calls_per_run search calls per run (keeps well inside 30/min).
- Date placeholders: "{since:30}" in a query becomes the date 30 days ago, which finds NEW projects
  (including zero-star ones) that popularity-sorted searches never surface.
- Dedupe is case-insensitive on owner/repo.
"""
import re
from datetime import datetime, timedelta, timezone

from .github_api import GitHubError, RateLimited
from .logger import get_logger

log = get_logger()
SINCE_RE = re.compile(r"\{since:(\d+)\}")


def expand_query(q, now):
    def repl(match):
        return (now - timedelta(days=int(match.group(1)))).strftime("%Y-%m-%d")
    return SINCE_RE.sub(repl, q)


def _accept(item, settings):
    """Return True if a search item is worth analyzing."""
    if item.get("archived") or item.get("fork"):
        return False
    stars = item.get("stargazers_count") or 0
    if stars < settings["min_stars"]:
        return False
    # Zero/low-star repos are only useful if they explain themselves.
    has_text = bool((item.get("description") or "").strip() or item.get("topics"))
    if stars < 3 and not has_text:
        return False
    return True


def discover(client, queries, settings, sleep, now=None, stats=None):
    """Return (found, calls). found maps lowercase owner/repo to {"item": ..., "categories": [...]}."""
    now = now or datetime.now(timezone.utc)
    pages = settings["search_pages_per_query"]
    per_page = settings["max_search_results_per_query"]
    budget = settings["max_search_calls_per_run"]
    found = {}
    calls = 0

    for query in queries:
        base_q = f"{expand_query(query['q'], now)} archived:false fork:false"
        for page in range(1, pages + 1):
            if calls >= budget:
                log.warning("Search budget of %s calls reached; stopping discovery early", budget)
                if stats is not None:
                    stats["budget_exhausted"] = True
                log.info("Discovery: %d unique candidates", len(found))
                return found, calls
            try:
                items = client.search_repositories(base_q, query.get("sort", "stars"), per_page, page)
            except RateLimited:
                raise
            except GitHubError as err:
                log.error("Search failed for %r page %s: %s", query["q"], page, err)
                if stats is not None:
                    stats["search_errors"] = stats.get("search_errors", 0) + 1
                break
            calls += 1
            sleep(settings["search_sleep_seconds"])

            for item in items:
                full_name = item.get("full_name")
                if not full_name or not _accept(item, settings):
                    continue
                key = full_name.lower()
                entry = found.setdefault(key, {"item": item, "categories": []})
                if query["category"] not in entry["categories"]:
                    entry["categories"].append(query["category"])

            if len(items) < per_page:
                break

    log.info("Discovery: %d unique candidates from %d queries in %d calls", len(found), len(queries), calls)
    return found, calls
