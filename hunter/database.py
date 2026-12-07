"""JSON 'database' stored in git: data/repos.json (history) and data/state.json (run status).

Writes are atomic (temp file + os.replace). A corrupt file raises instead of being silently overwritten.
"""
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .config import ROOT

DB_PATH = ROOT / "data" / "repos.json"
STATE_PATH = ROOT / "data" / "state.json"


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _load(path, default):
    path = Path(path)
    if not path.exists():
        return default
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _save_atomic(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2, sort_keys=True)
    os.replace(tmp, path)


def empty_db():
    return {"version": 1, "updated_at": None, "repos": {}}


def default_state():
    return {"last_scan_at": None, "last_success_at": None, "consecutive_failures": 0, "last_error": None}


def load_db(path=DB_PATH):
    return _load(path, empty_db())


def save_db(db, path=DB_PATH):
    db["updated_at"] = now_iso()
    _save_atomic(path, db)


def load_state(path=STATE_PATH):
    return _load(path, default_state())


def save_state(state, path=STATE_PATH):
    _save_atomic(path, state)


def _record_history(rec, limit):
    today = now_iso()[:10]
    entry = {"date": today, "stars": rec.get("stars", 0), "score": rec.get("score")}
    history = rec.setdefault("history", [])
    if history and history[-1]["date"] == today:
        history[-1] = entry
    else:
        history.append(entry)
    del history[:-limit]


def upsert_repo(db, full_name, fields, history_limit=60):
    """Create or update one repository record. Returns (record, is_new).

    `categories_add` in fields is merged into the category list, never replaces it.
    notified_at and notify_attempts are preserved across updates (duplicate-notification guard).
    """
    fields = dict(fields)
    add_categories = fields.pop("categories_add", [])
    repos = db.setdefault("repos", {})
    is_new = full_name not in repos
    rec = repos.get(full_name)
    if rec is None:
        rec = {
            "full_name": full_name,
            "first_seen": now_iso(),
            "categories": [],
            "analysis_status": "pending",
            "notified_at": None,
            "notify_attempts": 0,
            "history": [],
        }
        repos[full_name] = rec
    rec.update(fields)
    for category in add_categories:
        if category not in rec["categories"]:
            rec["categories"].append(category)
    rec["last_checked"] = now_iso()
    _record_history(rec, history_limit)
    return rec, is_new
