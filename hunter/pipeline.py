"""One scan: discover -> skip duplicates -> license + analysis (+ optional grounded AI) -> score -> store -> alert once.

Duplicate protection: records keyed by lowercase owner/repo; re-analysis only after refresh_days or
when the schema changes; an alert is sent at most once (notified_at); failed deliveries retry at most
MAX_NOTIFY_ATTEMPTS times. A confirmed Telegram delivery is the only thing that sets notified_at.

Run status is reported in stats. A run that stops early (rate limit, search budget) is 'partial'.
"""
from datetime import datetime, timedelta, timezone

from . import ai_provider
from .analysis import build_alert, build_full_report
from .analyzer import analyze
from .database import now_iso, upsert_repo
from .discovery import discover
from .github_api import GitHubError, RateLimited
from .license_check import classify_license
from .logger import get_logger
from .scoring import score_repo, tier_for

log = get_logger()
SCHEMA_VERSION = 3
MAX_NOTIFY_ATTEMPTS = 3


def _parse(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def needs_analysis(rec, refresh_days, now):
    if not rec or rec.get("schema_version") != SCHEMA_VERSION or not rec.get("last_analyzed"):
        return True
    return now - _parse(rec["last_analyzed"]) >= timedelta(days=refresh_days)


def metadata_fields(item):
    return {
        "full_name": item.get("full_name"),
        "url": item.get("html_url"),
        "description": item.get("description") or "",
        "language": item.get("language"),
        "topics": item.get("topics") or [],
        "stars": item.get("stargazers_count") or 0,
        "forks": item.get("forks_count") or 0,
        "open_issues": item.get("open_issues_count") or 0,
        "last_push": item.get("pushed_at"),
        "default_branch": item.get("default_branch") or "main",
        "created_at": item.get("created_at"),
    }


def alert_threshold(rec, settings):
    alert_class = rec.get("alert_class")
    threshold = settings["alert_thresholds"].get(alert_class)
    if threshold is None:
        return None
    if alert_class == "verified_free" and rec.get("tier") == "Hidden gem":
        threshold = min(threshold, settings["hidden_gem_min_score"])
    return threshold


def should_notify(rec, settings):
    if rec.get("notified_at") or rec.get("notify_attempts", 0) >= MAX_NOTIFY_ATTEMPTS:
        return False
    if rec.get("schema_version") != SCHEMA_VERSION:
        return False
    threshold = alert_threshold(rec, settings)
    return threshold is not None and (rec.get("score") or 0) >= threshold


def analyze_candidate(client, item, settings, now):
    """Return the fields to store for one analyzed repo. RateLimited/GitHubError propagate."""
    full_name = item["full_name"]
    spdx = client.license(full_name)
    readme = client.readme(full_name, settings["readme_max_chars"])
    license_info = classify_license(spdx, f"{item.get('description') or ''}\n{readme}")
    analysis = analyze(client, item, readme, settings)
    evidence = analysis.pop("evidence", [])
    scored = score_repo(item, readme, license_info, now)
    stars = item.get("stargazers_count") or 0
    tier = tier_for(scored["total"], stars, license_info["letter"], settings["hidden_gem_max_stars"])

    ai = ai_provider.summarize(item, evidence, license_info, settings)
    grounded = ai.get("grounded", 0) > 0
    fields = metadata_fields(item)
    fields.update({
        "license": license_info,
        "alert_class": license_info["alert_class"],
        "score": scored["total"],
        "score_breakdown": scored["breakdown"],
        "missing_evidence": scored["missing_evidence"],
        "tier": tier,
        "analysis": analysis,
        "ai": {k: ai.get(k) for k in ("status", "grounded", "rejected", "reason", "capabilities", "use_cases")},
        "analysis_source": "ai+deterministic" if grounded else "deterministic",
        "analysis_status": "analyzed",
        "schema_version": SCHEMA_VERSION,
        "last_analyzed": now_iso(),
    })
    return fields


def run_scan(client, db, settings, queries, notifier, sleep, now=None, detail_writer=None):
    """Run one scan. notifier(text) returns True / False / None. detail_writer(rec, text) is optional."""
    now = now or datetime.now(timezone.utc)
    stats = {
        "candidates": 0, "metadata_updated": 0, "analyzed": 0, "new": 0, "deferred": 0,
        "errors": 0, "inspection_incomplete": 0, "ai_grounded_records": 0,
        "search_calls": 0, "search_errors": 0, "all_searches_failed": False,
        "budget_exhausted": False, "rate_limited": False, "rate_limit_reason": None,
        "notified": 0, "notify_failed": 0, "notify_not_configured": 0, "pending_undelivered": 0,
    }
    try:
        candidates, search_calls = discover(client, queries, settings, sleep, now, stats)
    except RateLimited as err:
        log.warning("Discovery stopped by rate limit: %s", err)
        stats["rate_limited"] = True
        stats["rate_limit_reason"] = str(err)
        return stats
    stats["candidates"] = len(candidates)
    stats["search_calls"] = search_calls
    if stats["search_errors"] and not candidates:
        stats["all_searches_failed"] = True
        log.error("Every GitHub search failed; this run is NOT a healthy scan")
        return stats

    analyzed_this_run = 0
    for key, cand in candidates.items():
        item = cand["item"]
        categories = cand["categories"]
        existing = db["repos"].get(key)

        if existing and not needs_analysis(existing, settings["refresh_days"], now):
            fields = metadata_fields(item)
            fields["categories_add"] = categories
            upsert_repo(db, key, fields, settings["history_limit"])
            stats["metadata_updated"] += 1
            continue

        if analyzed_this_run >= settings["max_new_analyses_per_run"]:
            stats["deferred"] += 1
            continue

        try:
            fields = analyze_candidate(client, item, settings, now)
        except RateLimited as err:
            log.warning("Analysis stopped by rate limit: %s", err)
            stats["rate_limited"] = True
            stats["rate_limit_reason"] = f"{err}; stopped after {stats['analyzed']} analyzed repos"
            break
        except GitHubError as err:
            log.error("Skipping %s: %s", item.get("full_name"), err)
            stats["errors"] += 1
            continue

        fields["categories_add"] = categories
        is_new = existing is None
        rec, _ = upsert_repo(db, key, fields, settings["history_limit"])
        analyzed_this_run += 1
        stats["analyzed"] += 1
        if is_new:
            stats["new"] += 1
        if rec["analysis"].get("inspection", {}).get("status") != "complete":
            stats["inspection_incomplete"] += 1
        if rec.get("analysis_source") == "ai+deterministic":
            stats["ai_grounded_records"] += 1
        log.info("Analyzed %s: score %s, %s, inspection %s", rec["full_name"], rec["score"],
                 rec["alert_class"], rec["analysis"].get("inspection", {}).get("status"))

    pending = [r for r in db["repos"].values() if should_notify(r, settings)]
    pending.sort(key=lambda r: r.get("score") or 0, reverse=True)
    for rec in pending[: settings["max_notifications_per_run"]]:
        result = notifier(build_alert(rec))
        if result is True:
            rec["notified_at"] = now_iso()
            stats["notified"] += 1
            if detail_writer:
                detail_writer(rec, build_full_report(rec))
        elif result is False:
            rec["notify_attempts"] = rec.get("notify_attempts", 0) + 1
            stats["notify_failed"] += 1
        else:
            stats["notify_not_configured"] += 1

    stats["pending_undelivered"] = sum(
        1 for r in db["repos"].values() if should_notify(r, settings)
    )
    log.info("Scan finished: %s", stats)
    return stats
