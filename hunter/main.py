"""Command line entry point: python -m hunter {scan|daily|weekly|audit|detail OWNER/REPO}

Exit codes (GitHub Actions shows any non-zero as a failed run):
  0  success
  1  failed (every GitHub search failed, or an unexpected error)
  2  partial/incomplete (rate limit, search budget, Telegram did not confirm delivery),
     or a summary that Telegram did not confirm

Environment variables (GitHub Secrets in Actions; never hardcoded, never printed):
  GITHUB_TOKEN        optional here; GitHub Actions provides it automatically
  TELEGRAM_BOT_TOKEN  needed to deliver alerts and summaries
  TELEGRAM_CHAT_ID    needed to deliver alerts and summaries
  AI_BASE_URL, AI_API_KEY, AI_MODEL   optional; only used if config ai.enabled is true
"""
import argparse
import os
import sys
import time
from datetime import datetime, timezone

from . import reports
from .analysis import build_full_report
from .config import load_queries, load_settings
from .database import load_db, load_state, now_iso, save_db, save_state
from .github_api import GitHubClient, GitHubError
from .logger import get_logger
from .notify import Notifier
from .pipeline import SCHEMA_VERSION, run_scan, should_notify

log = get_logger()
EXIT_OK, EXIT_FAILED, EXIT_PARTIAL = 0, 1, 2


def _notifier():
    return Notifier(os.environ.get("TELEGRAM_BOT_TOKEN"), os.environ.get("TELEGRAM_CHAT_ID"))


def scan_outcome(stats):
    """Map run stats to (status, reason). status is success | partial | failed."""
    if stats.get("all_searches_failed"):
        return "failed", "every GitHub search failed (token, network, or GitHub outage)"
    reasons = []
    if stats.get("rate_limited"):
        reasons.append(f"GitHub rate limit stopped the run early: {stats.get('rate_limit_reason')}")
    if stats.get("budget_exhausted"):
        reasons.append("search budget reached; remaining queries run in the next scan")
    if stats.get("notify_failed"):
        reasons.append(f"Telegram did not confirm {stats['notify_failed']} alert(s); they will be retried")
    if reasons:
        return "partial", "; ".join(reasons)
    return "success", ""


def cmd_scan(settings):
    db = load_db()
    state = load_state()
    state["last_scan_at"] = now_iso()
    notifier = _notifier()
    status, reason = "failed", "unexpected stop before completion"
    exit_code = EXIT_FAILED
    stats = {}
    try:
        client = GitHubClient(token=os.environ.get("GITHUB_TOKEN"))
        stats = run_scan(
            client, db, settings, load_queries(), notifier.send, time.sleep,
            detail_writer=lambda rec, text: reports.write_detail(rec, text),
        )
        log.info("GitHub API calls this run: %s", client.calls)
        status, reason = scan_outcome(stats)
        if stats.get("notify_not_configured"):
            log.warning("Telegram not configured: %s. %s alert(s) waiting, none delivered",
                        notifier.missing_reason(), stats["notify_not_configured"])
    except GitHubError as err:
        status, reason = "failed", str(err)
        log.error("Scan failed: %s", reason)
    except Exception as err:  # keep database and state consistent even on unexpected bugs
        status, reason = "failed", f"unexpected {type(err).__name__}"
        log.exception("Scan crashed")
    finally:
        save_db(db)
        state["last_run_status"] = status
        state["last_run_reason"] = reason or None
        state["telegram_status"] = notifier.status if notifier.enabled else "not_configured"
        state["telegram_last_error"] = notifier.last_error
        state["pending_undelivered"] = sum(1 for r in db["repos"].values() if should_notify(r, settings))
        state["schema_version"] = SCHEMA_VERSION
        if status == "success":
            state["last_success_at"] = now_iso()
            state["consecutive_failures"] = 0
            state["last_error"] = None
        elif status == "partial":
            state["last_partial_at"] = now_iso()
            state["consecutive_failures"] = state.get("consecutive_failures", 0) + 1
            state["last_error"] = reason
        else:
            state["consecutive_failures"] = state.get("consecutive_failures", 0) + 1
            state["last_error"] = reason
        save_state(state)

    exit_code = {"success": EXIT_OK, "partial": EXIT_PARTIAL, "failed": EXIT_FAILED}[status]
    log.info("RUN STATUS: %s%s", status.upper(), f" - {reason}" if reason else "")
    return exit_code


def _deliver_summary(kind, text, notifier):
    result = notifier.send(text)
    if result is True:
        log.info("%s delivered and confirmed by Telegram", kind)
        return EXIT_OK
    if result is None:
        log.error("%s NOT delivered: %s", kind, notifier.missing_reason())
    else:
        log.error("%s NOT delivered: %s", kind, notifier.last_error)
    return EXIT_PARTIAL


def cmd_daily(settings):
    db = load_db()
    text, data = reports.build_daily(db)
    reports.write_report(f"daily-{data['date']}", text, data)
    return _deliver_summary("Daily summary", text, _notifier())


def cmd_weekly(settings):
    db = load_db()
    text, data = reports.build_weekly(db)
    reports.write_report(f"weekly-{data['week_ending']}", text, data)
    return _deliver_summary("Weekly report", text, _notifier())


def cmd_detail(settings, repo):
    db = load_db()
    rec = db["repos"].get(repo.lower())
    if not rec:
        log.error("%s is not in the database yet", repo)
        return EXIT_FAILED
    reports.write_detail(rec, build_full_report(rec))
    print(f"Wrote reports/details/{repo.replace('/', '__')}.md")
    return EXIT_OK


def cmd_audit(settings):
    db = load_db()
    state = load_state()
    repos = list(db["repos"].values())
    notifier = _notifier()

    def count(key_fn):
        out = {}
        for r in repos:
            k = key_fn(r)
            out[k] = out.get(k, 0) + 1
        return out

    incomplete = sum(1 for r in repos if (r.get("analysis") or {}).get("inspection", {}).get("status") != "complete")
    ai_cfg = settings.get("ai", {})
    lines = [
        f"AUDIT - {now_iso()}",
        f"Schema version expected: {SCHEMA_VERSION}",
        f"Repos in database: {len(repos)}",
        f"Records on current schema: {sum(1 for r in repos if r.get('schema_version') == SCHEMA_VERSION)}",
        f"Alert classes: {count(lambda r: r.get('alert_class') or 'unscored')}",
        f"License freedom: {count(lambda r: (r.get('license') or {}).get('freedom', 'none'))}",
        f"Access cost levels: {count(lambda r: (r.get('license') or {}).get('cost', 'none'))}",
        f"Tiers: {count(lambda r: r.get('tier') or 'Unscored')}",
        f"Inspections INCOMPLETE: {incomplete} of {len(repos)}",
        f"Alerts confirmed by Telegram (notified_at set): {sum(1 for r in repos if r.get('notified_at'))}",
        f"Alerts waiting for delivery (eligible, not sent): {state.get('pending_undelivered', 'unknown')}",
        f"Alert thresholds: {settings.get('alert_thresholds')}",
        f"Last run status: {state.get('last_run_status')} | reason: {state.get('last_run_reason')}",
        f"Last scan: {state.get('last_scan_at')}",
        f"Last success: {state.get('last_success_at')}",
        f"Last partial: {state.get('last_partial_at')}",
        f"Consecutive failed/partial runs: {state.get('consecutive_failures')}",
        f"Last error: {state.get('last_error')}",
        f"Telegram status (last run): {state.get('telegram_status')} | last error: {state.get('telegram_last_error')}",
        f"GITHUB_TOKEN present: {bool(os.environ.get('GITHUB_TOKEN'))}",
        f"TELEGRAM_BOT_TOKEN present: {bool(os.environ.get('TELEGRAM_BOT_TOKEN'))}",
        f"TELEGRAM_CHAT_ID present: {bool(os.environ.get('TELEGRAM_CHAT_ID'))}",
        f"Telegram configured: {notifier.enabled}" + ("" if notifier.enabled else f" ({notifier.missing_reason()})"),
        f"AI enabled in config: {bool(ai_cfg.get('enabled'))}",
        f"AI secrets present: base={bool(os.environ.get('AI_BASE_URL'))} key={bool(os.environ.get('AI_API_KEY'))} model={bool(os.environ.get('AI_MODEL'))}",
    ]
    text = "\n".join(lines)
    reports.write_report(f"audit-{datetime.now(timezone.utc):%Y-%m-%d-%H%M}", text, {"lines": lines})
    print(text)
    return EXIT_OK


def main(argv=None):
    parser = argparse.ArgumentParser(prog="hunter", description="GITHUB HUNTER 2.1")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("scan", "daily", "weekly", "audit"):
        sub.add_parser(name)
    detail = sub.add_parser("detail", help="write the full Hinglish report for OWNER/REPO")
    detail.add_argument("repo")
    args = parser.parse_args(argv)

    settings = load_settings()
    if args.command == "detail":
        return cmd_detail(settings, args.repo)
    handlers = {"scan": cmd_scan, "daily": cmd_daily, "weekly": cmd_weekly, "audit": cmd_audit}
    return handlers[args.command](settings)


if __name__ == "__main__":
    sys.exit(main())
