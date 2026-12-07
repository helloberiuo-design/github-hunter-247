"""Daily and weekly Hinglish summaries, grouped by alert class so restricted or unverified repos are never shown as free."""
import json
from datetime import datetime, timedelta, timezone

from .config import ROOT
from .license_check import ALERT_HEADLINES
from .pipeline import _parse

REPORTS = ROOT / "reports"
ORDER = ["verified_free", "restricted", "partially_paid", "unverified", "paid"]


def _since(db, days, now):
    cutoff = now - timedelta(days=days)
    rows = [r for r in db["repos"].values() if r.get("first_seen") and _parse(r["first_seen"]) >= cutoff]
    return sorted(rows, key=lambda r: r.get("score") or 0, reverse=True)


def _line(i, r):
    return f"{i}. {r.get('full_name')} | {r.get('score')}/100 | {r.get('tier')} | {r.get('url')}"


def _summary(r):
    return {
        "full_name": r.get("full_name"), "url": r.get("url"), "score": r.get("score"),
        "tier": r.get("tier"), "alert_class": r.get("alert_class"), "stars": r.get("stars"),
        "categories": r.get("categories", []),
    }


def _grouped_lines(rows, limit_per_class):
    lines = []
    for cls in ORDER:
        group = [r for r in rows if r.get("alert_class") == cls]
        if not group:
            continue
        lines.append(f"-- {ALERT_HEADLINES[cls]} ({len(group)})")
        lines += [_line(i, r) for i, r in enumerate(group[:limit_per_class], 1)]
    return lines


def build_daily(db, now=None):
    now = now or datetime.now(timezone.utc)
    rows = _since(db, 1, now)
    lines = [f"DAILY SUMMARY - {now:%Y-%m-%d}", f"Pichle 24 ghante mein naye repos: {len(rows)}", ""]
    lines += _grouped_lines(rows, 3) or ["Aaj koi naya repo nahi mila."]
    lines += ["", "Note: Scores automatic hain. 'VERIFIED FREE' ka matlab sirf license aur paid-dependency check pass hua; install se pehle README padhna."]
    data = {"date": f"{now:%Y-%m-%d}", "new_count": len(rows), "top": [_summary(r) for r in rows[:5]]}
    return "\n".join(lines), data


def build_weekly(db, now=None):
    now = now or datetime.now(timezone.utc)
    rows = _since(db, 7, now)
    groups = {}
    for r in rows:
        for category in r.get("categories") or ["General"]:
            groups.setdefault(category, []).append(r)
    tiers, classes = {}, {}
    for r in db["repos"].values():
        tiers[r.get("tier") or "Unscored"] = tiers.get(r.get("tier") or "Unscored", 0) + 1
        cls = r.get("alert_class") or "unscored"
        classes[cls] = classes.get(cls, 0) + 1

    lines = [f"WEEKLY REPORT - week ending {now:%Y-%m-%d}", f"Is hafte naye repos: {len(rows)}", ""]
    for category in sorted(groups):
        lines.append(f"## {category}")
        lines += _grouped_lines(groups[category], 3)
        lines.append("")
    if not groups:
        lines.append("Is hafte koi naya repo nahi mila.")
    lines.append("Database tiers: " + ", ".join(f"{k}: {v}" for k, v in sorted(tiers.items())))
    lines.append("Database license classes: " + ", ".join(f"{k}: {v}" for k, v in sorted(classes.items())))
    data = {
        "week_ending": f"{now:%Y-%m-%d}", "new_count": len(rows), "tier_counts": tiers, "class_counts": classes,
        "by_category": {c: [_summary(r) for r in groups[c][:3]] for c in groups},
    }
    return "\n".join(lines), data


def write_report(name, text, data):
    REPORTS.mkdir(exist_ok=True)
    (REPORTS / f"{name}.md").write_text(text + "\n", encoding="utf-8")
    with open(REPORTS / f"{name}.json", "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def write_detail(rec, text):
    """Detailed per-repo Hinglish report, saved when that repo's alert was delivered."""
    folder = REPORTS / "details"
    folder.mkdir(parents=True, exist_ok=True)
    safe = rec["full_name"].replace("/", "__")
    (folder / f"{safe}.md").write_text(text + "\n", encoding="utf-8")
