"""Paths and JSON config loading (stdlib only)."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_json(relative_path):
    with open(ROOT / relative_path, encoding="utf-8") as f:
        return json.load(f)


def load_settings():
    return load_json("config/settings.json")


def load_queries():
    return load_json("config/queries.json")["queries"]
