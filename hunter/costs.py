"""Access-cost assessment from README text. Heuristic: it returns evidence, never certainty.

Each clause (split on sentence and comma boundaries) is judged on its own, so negations
("No paid API required", "without an API key", "no subscription needed") are respected.

Cost levels, from least to most severe:
  none_detected              no access requirement found
  free_tier_limits           a free tier or free plan is mentioned (limits apply, no payment)
  free_key_required          a key or account is required and described as free
  key_required_cost_unstated a key or account is required; the README does not say it is free or paid
  paid_usage                 paid credits, pay-as-you-go or metered usage is required
  paid_subscription          a paid subscription or plan is required
  mandatory_billing          billing details or a credit card are required
  purchase_required          a purchase or license key is required
"""
import re

SEVERITY = [
    "none_detected",
    "free_tier_limits",
    "free_key_required",
    "key_required_cost_unstated",
    "paid_usage",
    "paid_subscription",
    "mandatory_billing",
    "purchase_required",
]

NEGATION = re.compile(
    r"\b(no|not|non|without|optional|optionally|doesn'?t|does not|do not|don'?t|never|isn'?t|"
    r"is not|are not|no need|need not|needn'?t|not required|not needed)\b",
    re.IGNORECASE,
)
REQUIRE = re.compile(
    r"\b(requires?|required|needs?|needed|must|mandatory|prerequisites?|you will need|have to|has to)\b",
    re.IGNORECASE,
)
USE_CONTEXT = re.compile(r"\b(to (use|run|unlock|access|get started)|will cost|costs?|charged)\b", re.IGNORECASE)
FREE_TIER = re.compile(r"\bfree (tier|plan|quota|usage)\b", re.IGNORECASE)
FREE_KEY = re.compile(r"\bfree (api |access )?(key|token|account|registration|sign[- ]?up)\b", re.IGNORECASE)
MANDATORY_BILLING = re.compile(
    r"\b(credit card|billing (account|details|information|required)|payment (method|details|information))\b",
    re.IGNORECASE,
)
PURCHASE = re.compile(r"\b(purchase|buy|license key|one[- ]time (fee|payment)|paid[- ]only)\b", re.IGNORECASE)
PAID_SUBSCRIPTION = re.compile(
    r"\b(subscription|paid plan|pro plan|premium (plan|account)|paid account|paid membership)\b", re.IGNORECASE
)
PAID_USAGE = re.compile(
    r"\b(paid|credits?|pay[- ]as[- ]you[- ]go|pay[- ]per[- ]use|metered|usage[- ]based|per[- ]token)\b",
    re.IGNORECASE,
)
KEY = re.compile(r"\b(api key|api token|access token|token|account|registration|sign[- ]?up)\b", re.IGNORECASE)

CLAUSE_SPLIT = re.compile(r"[.;\n!?,]|\s-\s|\bbut\b|\bhowever\b|\bwhile\b", re.IGNORECASE)


def _clauses(text):
    for part in CLAUSE_SPLIT.split(text or ""):
        part = part.strip()
        if len(part) >= 4:
            yield part


def _classify_clause(clause):
    """Return a cost level for one clause, or None if the clause says nothing about access cost."""
    if NEGATION.search(clause):
        return None
    has_req = bool(REQUIRE.search(clause)) or bool(USE_CONTEXT.search(clause))
    if has_req and MANDATORY_BILLING.search(clause):
        return "mandatory_billing"
    if has_req and PURCHASE.search(clause):
        return "purchase_required"
    if has_req and PAID_SUBSCRIPTION.search(clause):
        return "paid_subscription"
    if has_req and FREE_KEY.search(clause):
        return "free_key_required"
    if has_req and PAID_USAGE.search(clause):
        return "paid_usage"
    if has_req and KEY.search(clause):
        return "key_required_cost_unstated"
    if FREE_TIER.search(clause):
        return "free_tier_limits"
    return None


def assess_cost(text):
    """Return {"cost": level, "evidence": [{"level", "clause"}]}. Highest severity wins."""
    evidence = []
    best = "none_detected"
    for clause in _clauses(text):
        level = _classify_clause(clause)
        if level is None:
            continue
        evidence.append({"level": level, "clause": clause[:160]})
        if SEVERITY.index(level) > SEVERITY.index(best):
            best = level
    return {"cost": best, "evidence": evidence[:12]}
