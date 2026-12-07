"""Deterministic license verification. Separates license FREEDOM from access COST.

FREEDOM (what the license permits):
  open_source       permissive OSI-style license (MIT, Apache-2.0, BSD, ISC, ...)
  copyleft          OSI copyleft (GPL, AGPL, LGPL, MPL, ...): free, with conditions
  non_commercial    non-commercial / personal use only: NOT open-source, NOT free for commercial use
  source_available  code visible, license not recognised: NOT open-source
  unknown           no license detected: reuse rights unclear

COST (from hunter/costs.py; heuristic, see that module for levels).

ALERT CLASS (notification filter):
  verified_free   open_source + cost is none / free tier / free key   -> the only class called free
  restricted      copyleft or non_commercial                          -> not fully free
  unverified      source_available, unknown, or cost stated as unclear -> do not assume free
  partially_paid  paid usage, subscription or billing is required     -> core free, service costs money
  paid            purchase or license key required                    -> treat as paid

Letter (scoring): A open_source + free cost, B copyleft, C unverified/non-commercial/source-available,
D paid access on an open-source or copyleft core, E purchase required.
"""
import re

from .costs import assess_cost

PERMISSIVE = {
    "MIT", "APACHE-2.0", "BSD-2-CLAUSE", "BSD-3-CLAUSE", "ISC",
    "UNLICENSE", "0BSD", "CC0-1.0", "BSL-1.0", "ZLIB",
}
COPYLEFT_PREFIXES = ("GPL-", "AGPL-", "LGPL-", "MPL-", "EPL-", "CDDL-", "EUPL-")
NON_COMMERCIAL_TEXT = [
    r"non[- ]?commercial",
    r"not for commercial use",
    r"personal use only",
    r"no commercial use",
    r"commercial use (is )?(not permitted|prohibited|not allowed)",
]

FREEDOM_LABELS = {
    "open_source": "Open-source (permissive license)",
    "copyleft": "Open-source with copyleft conditions",
    "non_commercial": "NOT open-source: non-commercial use only",
    "source_available": "Source visible, license NOT verified (not open-source)",
    "unknown": "No license detected: reuse rights unclear",
}
COST_LABELS = {
    "none_detected": "No paid access requirement found in README (verify)",
    "free_tier_limits": "Free tier mentioned; usage limits apply",
    "free_key_required": "Free API key or account required (no payment stated)",
    "key_required_cost_unstated": "API key or account required; README does not say whether it costs money",
    "paid_usage": "Paid credits or metered usage required (heuristic)",
    "paid_subscription": "Paid subscription or plan required (heuristic)",
    "mandatory_billing": "Billing details or credit card required (heuristic)",
    "purchase_required": "Purchase or license key required (heuristic)",
}
ALERT_HEADLINES = {
    "verified_free": "VERIFIED FREE (open-source, no paid access requirement found)",
    "restricted": "RESTRICTED (not fully free: copyleft or non-commercial)",
    "unverified": "UNVERIFIED (do not assume free)",
    "partially_paid": "PARTIALLY PAID (free core, paid service needed)",
    "paid": "PAID (purchase or license key)",
}
PAID_COSTS = {"paid_usage", "paid_subscription", "mandatory_billing"}
FREE_COSTS = {"none_detected", "free_tier_limits", "free_key_required"}


def _is_non_commercial_text(text):
    return any(re.search(p, text, re.IGNORECASE) for p in NON_COMMERCIAL_TEXT)


def classify_license(spdx, text=""):
    text = text or ""
    raw = (spdx or "").strip()
    upper = raw.upper()
    notes = []

    if upper in PERMISSIVE:
        freedom = "open_source"
    elif upper.startswith(COPYLEFT_PREFIXES):
        freedom = "copyleft"
        notes.append("Copyleft: free to use, but modified versions must share source under the same license.")
    elif "-NC" in upper or "NON-COMMERCIAL" in upper:
        freedom = "non_commercial"
    elif raw and upper not in ("NOASSERTION", "NONE", "OTHER"):
        freedom = "source_available"
        notes.append(f"License '{raw}' is not on the verified open-source list. Read the LICENSE file.")
    else:
        freedom = "unknown"

    if freedom in ("unknown", "source_available") and _is_non_commercial_text(text):
        freedom = "non_commercial"
        notes.append("README text says non-commercial or personal use only.")
    if freedom == "non_commercial":
        notes.append("NOT open-source and NOT free for commercial use.")
    if freedom == "unknown":
        notes.append("No open-source license detected. Source may be public, but reuse rights are unclear.")
    if freedom == "source_available":
        notes.append("Source is visible, but this is not an open-source license.")

    assessed = assess_cost(text)
    cost = assessed["cost"]
    for ev in assessed["evidence"]:
        if ev["level"] not in ("none_detected", "free_tier_limits"):
            notes.append(f"Access evidence ({ev['level']}): \"{ev['clause']}\" - heuristic, verify.")

    if cost == "purchase_required":
        letter = "E"
    elif cost in PAID_COSTS and freedom in ("open_source", "copyleft"):
        letter = "D"
    elif cost == "key_required_cost_unstated" and freedom in ("open_source", "copyleft"):
        letter = "C"
        notes.append("Cost of the required key/account is not stated; not verified as free.")
    elif freedom == "open_source":
        letter = "A"
    elif freedom == "copyleft":
        letter = "B"
    else:
        letter = "C"

    if letter == "A":
        alert = "verified_free"
    elif letter == "B" or freedom == "non_commercial":
        alert = "restricted"
    elif letter == "D":
        alert = "partially_paid"
    elif letter == "E":
        alert = "paid"
    else:
        alert = "unverified"

    return {
        "letter": letter,
        "spdx": raw or None,
        "freedom": freedom,
        "cost": cost,
        "cost_evidence": assessed["evidence"],
        "alert_class": alert,
        "freedom_label": FREEDOM_LABELS[freedom],
        "cost_label": COST_LABELS[cost],
        "alert_headline": ALERT_HEADLINES[alert],
        "fully_free": alert == "verified_free",
        "notes": notes,
    }


LICENSE_POINTS = {"A": 10, "B": 7, "D": 4, "C": 2, "E": 0}
