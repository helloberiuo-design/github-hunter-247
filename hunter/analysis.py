"""Hinglish text builders.

Every line states its source:
  - 'files' = read from the repo (README, SKILL.md, manifests, tree)
  - 'inferred' = repo-specific use case inferred from a keyword (the keyword is named)
  - 'AI' = produced by the optional AI provider and grounded (quote verified) or not shown
Nothing is shown as AI unless grounded AI output exists. Security is never claimed as audited.
"""
from .license_check import ALERT_HEADLINES
from .usecases import default_for_category, repo_use_cases

NOT_DOC = "README/files mein documented nahi"
SECURITY_LINE = ("Security: real vulnerability scan NAHI hua (score sirf GitHub metadata par hai). "
                 "Untrusted code install karne se pehle review karna.")


def _analysis(rec):
    return rec.get("analysis") or {}


def _lic(rec):
    return rec.get("license") or {}


def _inspection_line(rec):
    insp = _analysis(rec).get("inspection") or {}
    if not insp:
        return "Inspection: status unknown (old record, re-analysis pending)"
    if insp.get("status") == "complete":
        return "Inspection: COMPLETE (full tree read; supported manifests parsed)"
    reasons = "; ".join(insp.get("limits", [])) or "reason not recorded"
    return f"Inspection: INCOMPLETE - {reasons}"


def _cost_line(rec):
    lic = _lic(rec)
    ev = (lic.get("cost_evidence") or [])
    text = lic.get("cost_label", "Not verified")
    if ev:
        text += f" [evidence: \"{ev[0]['clause'][:120]}\"]"
    return text


def _use_cases(rec):
    """Return (lines, source_tags). Deterministic first, then grounded AI use cases."""
    an = _analysis(rec)
    blob = " ".join(
        list(an.get("features", [])) + [rec.get("description") or ""]
        + list(rec.get("topics") or []) + [((an.get("claude_skill") or {}).get("description") or "")]
    )
    lines = []
    for uc in repo_use_cases(blob):
        lines.append(f"- {uc['text']} (inferred: {uc['basis']})")
    ai = rec.get("ai") or {}
    for uc in ai.get("use_cases", []):
        lines.append(f"- {uc['text']} (AI, grounded in {uc['source']} {uc['evidence_id']})")
    if not lines:
        lines.append("- " + default_for_category(_first_category(rec)))
    return lines


def _first_category(rec):
    cats = rec.get("categories") or []
    return cats[0] if cats else ""


def _ai_line(rec):
    ai = rec.get("ai") or {}
    status = ai.get("status")
    if rec.get("analysis_source") == "ai+deterministic" and ai.get("grounded"):
        caps = "; ".join(c["text"] for c in ai.get("capabilities", [])) or "none"
        return (f"AI analysis: GROUNDED ({ai.get('grounded')} claims verified against repo text). "
                f"Capabilities: {caps}")
    if status == "disabled":
        return "AI analysis: nahi chala (AI off hai; sirf deterministic analysis)."
    if status in ("not_configured", "invalid_url"):
        return f"AI analysis: nahi chala ({ai.get('reason', 'not configured')}); deterministic analysis hi hai."
    if status == "no_grounded_output":
        return "AI analysis: AI ne jawab diya, par koi claim repo text se verify nahi hua; use nahi kiya gaya."
    return f"AI analysis: nahi chala ({ai.get('reason', 'unknown')}); deterministic analysis hi hai."


def build_alert(rec):
    lic = _lic(rec)
    an = _analysis(rec)
    paid = an.get("paid_apis", {})
    skill = an.get("claude_skill")
    lines = [
        "NEW REPOSITORY DISCOVERED!",
        f"Alert class: {ALERT_HEADLINES.get(rec.get('alert_class'), 'UNVERIFIED')}",
        _inspection_line(rec),
        "",
        f"Repository: {rec.get('full_name')}",
        f"Category: {', '.join(rec.get('categories') or ['General'])}",
        f"Purpose (repo ka apna description): {rec.get('description') or 'Description nahi diya gaya.'}",
        "",
        f"Features (files se): {', '.join(an.get('features', [])[:5]) or NOT_DOC}",
        f"Install (files se): {', '.join(an.get('install_commands', [])[:3]) or NOT_DOC}",
        f"Dependencies (files se): {', '.join(an.get('dependencies', [])[:10]) or NOT_DOC}",
        f"Paid access: required (heuristic) = {', '.join(paid.get('required_heuristic', [])) or 'none found'}; "
        f"mentioned = {', '.join(paid.get('mentioned', [])) or 'none'}",
    ]
    if an.get("unsupported_manifests") or (an.get("inspection") or {}).get("unsupported_manifests"):
        unsup = (an.get("inspection") or {}).get("unsupported_manifests", [])
        lines.append(f"Unsupported manifests (not parsed): {', '.join(unsup)}")
    if skill:
        lines.append(f"Claude Skill (SKILL.md): {skill.get('name') or 'name nahi mila'} - {skill.get('description') or ''}")
    lines += ["", "Tum isse kya kar sakte ho?"] + _use_cases(rec) + [
        "",
        f"License: {lic.get('freedom_label', 'Not verified')} (SPDX: {lic.get('spdx') or 'nahi mila'})",
        f"Cost: {_cost_line(rec)}",
        f"GitHub Stars: {rec.get('stars', 0)} | Forks: {rec.get('forks', 0)}",
        f"Maintenance: last push {(rec.get('last_push') or 'unknown')[:10]}",
        SECURITY_LINE,
        _ai_line(rec),
        "Limitations: " + "; ".join(list(lic.get("notes", [])) + list(rec.get("missing_evidence", [])))[:900],
        f"GitHub Link: {rec.get('url')}",
        f"Agent Verdict: Score {rec.get('score')}/100 - {rec.get('tier')}. "
        "Automatic scoring hai; install se pehle README aur LICENSE khud padhna.",
    ]
    return "\n".join(line for line in lines if line is not None)


def build_full_report(rec):
    lic = _lic(rec)
    an = _analysis(rec)
    paid = an.get("paid_apis", {})
    hw = an.get("hardware", {})
    struct = an.get("structure", {})
    skill = an.get("claude_skill")
    insp = an.get("inspection") or {}
    sec = an.get("security_checks") or {}
    not_doc = set(an.get("not_documented", []))

    def section(title, body):
        return f"## {title}\n\n{body}\n"

    parts = [f"# {rec.get('full_name')} - detailed Hinglish report\n"]
    parts.append(section("Inspection status", f"- {_inspection_line(rec)}\n"
                         f"- Files read: {', '.join(insp.get('files_read', [])) or 'none'}\n"
                         f"- Tree source: {insp.get('tree_source', 'unknown')}"))
    parts.append(section("1-2. Naam aur URL", f"- Repo: {rec.get('full_name')}\n- URL: {rec.get('url')}"))
    parts.append(section("3. Main purpose (repo ka apna description)", rec.get("description") or "Description nahi diya gaya."))
    parts.append(section("4. Category", ", ".join(rec.get("categories") or ["General"])))
    parts.append(section("5. Important features (files se)",
                         "\n".join(f"- {f}" for f in an.get("features", [])) or f"- {NOT_DOC}"))
    parts.append(section("6-7. Practical kaam aur use cases", "\n".join(_use_cases(rec))))
    parts.append(section("8. Installation (files se)",
                         "\n".join(f"- `{c}`" for c in an.get("install_commands", [])) or f"- {NOT_DOC}"))
    parts.append(section("9. Languages / structure",
                         f"- Primary language: {rec.get('language') or 'unknown'}\n"
                         f"- File types: {', '.join(struct.get('top_extensions', [])) or 'unknown'}\n"
                         f"- Top folders: {', '.join(struct.get('top_folders', [])) or 'unknown'}\n"
                         f"- Tests: {struct.get('has_tests', 'unknown')}, CI: {struct.get('has_ci', 'unknown')}, "
                         f"Docker: {struct.get('has_docker', 'unknown')}"))
    dep_lines = [f"- {d}" for d in an.get("dependencies", [])]
    dep_lines += [f"- NOTE: {n}" for n in insp.get("dependency_parse_notes", [])]
    dep_lines += [f"- UNSUPPORTED (not parsed): {u}" for u in insp.get("unsupported_manifests", [])]
    parts.append(section("10. Dependencies", "\n".join(dep_lines) or f"- {NOT_DOC}"))
    parts.append(section("11. Hardware / compatibility (documented only)",
                         "\n".join(f"- {n}" for n in hw.get("notes", []) + [f"Version: {v}" for v in hw.get("versions", [])])
                         or f"- {NOT_DOC}"))
    parts.append(section("12. License aur cost",
                         f"- Freedom: {lic.get('freedom_label')}\n- SPDX: {lic.get('spdx') or 'nahi mila'}\n"
                         f"- Cost: {_cost_line(rec)}\n- Alert class: {ALERT_HEADLINES.get(rec.get('alert_class'))}"))
    parts.append(section("13. Paid access (heuristic)",
                         f"- Required (heuristic): {', '.join(paid.get('required_heuristic', [])) or 'none found'}\n"
                         f"- Free access (heuristic): {', '.join(paid.get('free_access', [])) or 'none found'}\n"
                         f"- Mentioned: {', '.join(paid.get('mentioned', [])) or 'none'}"))
    parts.append(section("14. Stars aur forks", f"- Stars: {rec.get('stars', 0)}\n- Forks: {rec.get('forks', 0)}"))
    parts.append(section("15. Maintenance", f"- Last push: {(rec.get('last_push') or 'unknown')[:10]}"))
    parts.append(section("16. Limitations",
                         "\n".join(f"- {x}" for x in list(lic.get("notes", [])) + list(rec.get("missing_evidence", []))
                                   + insp.get("limits", [])) or "- none recorded"))
    parts.append(section("17. Security checks",
                         "- Performed: " + "; ".join(sec.get("performed", [])) + "\n"
                         "- NOT performed:\n" + "\n".join(f"  - {x}" for x in sec.get("not_performed", []))))
    parts.append(section("18. Integration possibilities",
                         "- Keywords/topics: " + (", ".join(rec.get("topics") or []) or "none")
                         + (f"\n- Claude Skill: {skill.get('name') or 'yes'}" if skill else "")))
    parts.append(section("19. Beginner ya advanced",
                         "Automatic classification nahi hai. Install commands aur dependencies dekh kar decide karna."))
    parts.append(section("20. Final recommendation",
                         f"Score {rec.get('score')}/100 - {rec.get('tier')}. "
                         f"Not documented (khud check karna): {', '.join(sorted(not_doc)) or 'none'}."))
    ai = rec.get("ai") or {}
    if rec.get("analysis_source") == "ai+deterministic":
        caps = "\n".join(f"- {c['text']} (evidence {c['evidence_id']})" for c in ai.get("capabilities", []))
        parts.append(section("AI analysis (grounded claims only)", caps or "- none"))
    else:
        parts.append(section("AI analysis", _ai_line(rec)))
    return "\n".join(parts)
