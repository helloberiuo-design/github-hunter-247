"""Deterministic 100-point scoring. Stars are only a small part of 'community' (max 10 of 100).

Components (max points):
  usefulness 20 | technical 15 | documentation 15 | maintenance 15
  community 10 | integration 10 | license 10 | reliability 5 (METADATA ONLY, not a security audit)
"""
import math
import re
from datetime import datetime, timezone

from .license_check import LICENSE_POINTS

INTEGRATION_KEYWORDS = [
    "api", "cli", "docker", "python", "javascript", "typescript", "mcp",
    "github action", "webhook", "sdk", "plugin", "n8n", "node",
]
HEADING_RE = re.compile(r"^#{1,6}\s", re.MULTILINE)
INSTALL_RE = re.compile(r"\b(install|installation|usage|quick ?start|getting started)\b", re.IGNORECASE)


def _parse(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def days_since(ts, now):
    if not ts:
        return None
    return (now - _parse(ts)).days


def score_repo(repo, readme, license_info, now=None):
    now = now or datetime.now(timezone.utc)
    desc = repo.get("description") or ""
    topics = repo.get("topics") or []
    readme = readme or ""
    text = (desc + "\n" + readme).lower()
    missing = []
    parts = {}

    # Usefulness (20): description, topics, README depth
    u = 0
    if len(desc) >= 30:
        u += 5
    elif desc:
        u += 2
    else:
        missing.append("No repository description")
    u += min(10, 2 * min(len(topics), 5))
    if len(readme) >= 2000:
        u += 5
    elif readme:
        u += 2
    parts["usefulness"] = min(20, u)

    # Technical (15): language, install/usage instructions, non-trivial size
    t = 0
    if repo.get("language"):
        t += 5
    else:
        missing.append("No primary language detected")
    if INSTALL_RE.search(readme):
        t += 5
    else:
        missing.append("No install or usage section found in README")
    if (repo.get("size") or 0) >= 50:
        t += 5
    parts["technical"] = min(15, t)

    # Documentation (15): README length and structure
    headings = len(HEADING_RE.findall(readme))
    parts["documentation"] = min(15, min(10, len(readme) // 600) + min(5, headings))
    if not readme:
        missing.append("README not fetched or empty")

    # Maintenance (15): recency of last push
    age = days_since(repo.get("pushed_at") or repo.get("last_push"), now)
    if age is None:
        maintenance = 0
        missing.append("Last push date unknown")
    elif age <= 30:
        maintenance = 15
    elif age <= 90:
        maintenance = 11
    elif age <= 180:
        maintenance = 7
    elif age <= 365:
        maintenance = 3
    else:
        maintenance = 0
    parts["maintenance"] = maintenance

    # Community (10): log-scaled so huge star counts cannot dominate
    stars = repo.get("stargazers_count", repo.get("stars", 0)) or 0
    forks = repo.get("forks_count", repo.get("forks", 0)) or 0
    community = min(6, math.log10(stars + 1) * 2) + min(4, math.log10(forks + 1) * 2)
    parts["community"] = round(min(10, community), 1)

    # Integration (10): keyword evidence of connectability
    hits = sum(1 for k in INTEGRATION_KEYWORDS if k in text)
    parts["integration"] = min(10, 2 * hits)

    # License (10): from license_check
    letter = license_info["letter"]
    parts["license"] = LICENSE_POINTS[letter]
    if letter == "C":
        missing.append("No verified open-source license")

    # Reliability (5): metadata only. This is NOT a vulnerability check.
    s = 0
    if not repo.get("archived"):
        s += 2
    else:
        missing.append("Repository is archived (no longer maintained)")
    if not repo.get("fork"):
        s += 1
    if (repo.get("open_issues_count", repo.get("open_issues", 0)) or 0) <= 100:
        s += 2
    parts["reliability"] = s

    total = round(sum(parts.values()), 1)
    if repo.get("archived"):
        total = min(total, 40)
    return {"total": total, "breakdown": parts, "missing_evidence": missing}


def tier_for(total, stars, letter, hidden_max_stars=500):
    if letter == "E" or total < 45:
        return "Not recommended"
    if total >= 80 and letter in ("A", "B"):
        return "Essential"
    if stars < hidden_max_stars and total >= 70:
        return "Hidden gem"
    if total >= 70:
        return "Advanced"
    return "Experimental"
