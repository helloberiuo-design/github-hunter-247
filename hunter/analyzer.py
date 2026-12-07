"""Deterministic repository analysis from REAL files: README, SKILL.md, manifests and the file tree.

Rules:
- Only facts found in fetched files are reported. Anything not found goes to 'not_documented'.
- Inspection status is explicit: 'complete' only when the full tree was read and every
  supported manifest that exists was parsed. Otherwise the status is INCOMPLETE and says why.
- Unsupported manifest formats are listed, never silently ignored.
- Paid-access detection reuses hunter/costs.py (negation-aware). It is a heuristic.
- RateLimited is never swallowed here; it must reach the scan loop so the run is marked partial.
"""
import json
import posixpath
import re
from collections import Counter

from .costs import CLAUSE_SPLIT, assess_cost
from .github_api import GitHubError, RateLimited
from .logger import get_logger

log = get_logger()

PARSED_BASENAMES = {
    "package.json", "pyproject.toml", "Cargo.toml", "go.mod", "setup.py",
    "docker-compose.yml", "docker-compose.yaml",
}
UNSUPPORTED_BASENAMES = {
    "Gemfile", "pom.xml", "build.gradle", "build.gradle.kts", "composer.json",
    "pubspec.yaml", "mix.exs", "Pipfile", "environment.yml", "conanfile.txt",
}
PAID_SERVICES = {
    "OpenAI": r"\bopenai\b",
    "Anthropic": r"\banthropic\b",
    "ElevenLabs": r"elevenlabs",
    "Replicate": r"\breplicate\b",
    "Runway": r"\brunway(ml)?\b",
    "Pinecone": r"pinecone",
    "Stripe": r"\bstripe\b",
    "Twilio": r"twilio",
    "AWS": r"\baws\b|amazon web services",
    "Google Cloud": r"google cloud|gcloud",
    "Azure": r"\bazure\b",
    "Midjourney": r"midjourney",
    "Hugging Face": r"hugging ?face",
    "Google Gemini": r"\bgemini\b",
}
PAID_LEVELS = {"paid_usage", "paid_subscription", "mandatory_billing", "purchase_required", "key_required_cost_unstated"}
FREE_LEVELS = {"free_key_required", "free_tier_limits"}

HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$", re.MULTILINE)
BULLET_RE = re.compile(r"^\s*[-*]\s+(.+?)\s*$", re.MULTILINE)
INSTALL_CMD_RE = re.compile(
    r"^\s*\$?\s*((pip3?|uv|npm|pnpm|yarn|bun|cargo|go|docker|git|brew|apt(-get)?|poetry|conda|pipx|npx)\s+[^\n]+)$",
    re.MULTILINE,
)
HARDWARE_RE = re.compile(
    r"[^\n.]*\b(GPU|VRAM|CUDA|GB RAM|\d+\s?GB|Raspberry Pi|Apple Silicon|Windows|macOS|Linux|Android|iOS)\b[^\n.]*",
    re.IGNORECASE,
)
VERSION_RE = re.compile(r"\b(Python|Node(\.js)?|Java|Go|Rust|Ruby|PHP)\s*(>=|>|v|version)?\s*\d+(\.\d+)*\+?", re.IGNORECASE)
FEATURE_SECTION_RE = re.compile(r"feature|what it does|highlights|capabilit", re.IGNORECASE)
INSTALL_SECTION_RE = re.compile(r"install|setup|getting started|quick ?start|usage", re.IGNORECASE)
SECTION_LIMIT = 12


def _sections(markdown):
    matches = list(HEADING_RE.finditer(markdown or ""))
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(markdown)
        yield m.group(2), markdown[m.end():end]


def extract_features(readme):
    feats = []
    for title, body in _sections(readme):
        if FEATURE_SECTION_RE.search(title):
            feats += BULLET_RE.findall(body)
    out, seen = [], set()
    for f in feats:
        if f not in seen:
            seen.add(f)
            out.append(f[:200])
    return out[:SECTION_LIMIT]


def extract_install(readme):
    commands = []
    for title, body in _sections(readme):
        if INSTALL_SECTION_RE.search(title):
            commands += [c[0].strip() for c in INSTALL_CMD_RE.findall(body)]
    if not commands:
        commands = [c[0].strip() for c in INSTALL_CMD_RE.findall(readme or "")]
    out, seen = [], set()
    for c in commands:
        c = c[:200]
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out[:8]


def extract_hardware(readme):
    found = []
    for m in HARDWARE_RE.finditer(readme or ""):
        line = m.group(0).strip()
        if line and line not in found:
            found.append(line[:200])
    versions = [m.group(0).strip() for m in VERSION_RE.finditer(readme or "")]
    return {"notes": found[:6], "versions": sorted(set(versions))[:6]}


def paid_api_findings(readme):
    """Per clause: a service name in a clause that also says it is required, paid, or unstated."""
    mentioned, required, free = set(), set(), set()
    for clause in CLAUSE_SPLIT.split(readme or ""):
        clause = clause.strip()
        if len(clause) < 4:
            continue
        names = [n for n, pat in PAID_SERVICES.items() if re.search(pat, clause, re.IGNORECASE)]
        if not names:
            continue
        mentioned.update(names)
        level = assess_cost(clause)["cost"]
        if level in PAID_LEVELS:
            required.update(names)
        elif level in FREE_LEVELS:
            free.update(names)
    return {
        "mentioned": sorted(mentioned),
        "required_heuristic": sorted(required),
        "free_access": sorted(free - required),
    }


def parse_skill_md(text):
    if not text.startswith("---"):
        return None
    parts = text.split("---", 2)
    if len(parts) < 3:
        return None
    front = parts[1]
    name = re.search(r"^name:\s*(.+)$", front, re.MULTILINE)
    desc = re.search(r"^description:\s*(.+)$", front, re.MULTILINE)
    return {
        "name": name.group(1).strip().strip("\"'") if name else None,
        "description": desc.group(1).strip().strip("\"'")[:300] if desc else None,
    }


def _name_from_spec(spec):
    return re.split(r"[<>=!~\[ ;@(]", spec.strip())[0].strip()


def _parse_one(path, text, deps, notes):
    base = posixpath.basename(path)
    if re.match(r"^requirements.*\.txt$", base):
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith(("-r", "-c")):
                notes.append(f"{path}: include line '{line}' not followed (unsupported)")
                continue
            if line.startswith("-e") or "://" in line or line.startswith("git+"):
                notes.append(f"{path}: URL/editable dependency '{line[:60]}' not resolved")
                continue
            name = _name_from_spec(line)
            if name:
                deps.add(name)
    elif base == "package.json":
        try:
            data = json.loads(text)
            for key in ("dependencies", "devDependencies"):
                deps.update((data.get(key) or {}).keys())
        except ValueError:
            notes.append(f"{path} could not be parsed (invalid JSON)")
    elif base == "pyproject.toml":
        m = re.search(r"^\s*dependencies\s*=\s*\[(.*?)\]", text, re.DOTALL | re.MULTILINE)
        if m:
            deps.update(_name_from_spec(x) for x in re.findall(r'"([^"]+)"', m.group(1)))
        p = re.search(r"\[tool\.poetry\.dependencies\](.*?)(\n\[|\Z)", text, re.DOTALL)
        if p:
            for key in re.findall(r"^([A-Za-z0-9_.\-]+)\s*=", p.group(1), re.MULTILINE):
                if key.lower() != "python":
                    deps.add(key)
    elif base == "Cargo.toml":
        m = re.search(r"\[dependencies\](.*?)(\n\[|\Z)", text, re.DOTALL)
        if m:
            deps.update(re.findall(r"^([A-Za-z0-9_\-]+)\s*=", m.group(1), re.MULTILINE))
    elif base == "go.mod":
        for block in re.findall(r"require\s*\((.*?)\)", text, re.DOTALL):
            deps.update(re.findall(r"^\s*([\w.\-/]+)\s+v[\w.\-+]+", block, re.MULTILINE))
        deps.update(re.findall(r"^require\s+([\w.\-/]+)\s+v", text, re.MULTILINE))
    elif base == "setup.py":
        m = re.search(r"install_requires\s*=\s*\[(.*?)\]", text, re.DOTALL)
        if m:
            deps.update(_name_from_spec(x) for x in re.findall(r"[\"']([^\"']+)[\"']", m.group(1)))
        else:
            notes.append(f"{path}: install_requires not found as a literal list (not parsed)")
    elif base.startswith("Dockerfile"):
        for img in re.findall(r"^\s*FROM\s+(\S+)", text, re.MULTILINE):
            deps.add(f"base-image:{img}")
        for pkgs in re.findall(r"(?:pip3? install|npm install(?: -g)?|apt(?:-get)? install)([^\n&|;]*)", text):
            for tok in pkgs.split():
                if not tok.startswith("-") and re.match(r"^[A-Za-z0-9@][\w.\-@/]*$", tok):
                    deps.add(tok)
    elif base in ("docker-compose.yml", "docker-compose.yaml"):
        for img in re.findall(r"^\s*image:\s*(\S+)", text, re.MULTILINE):
            deps.add(f"service-image:{img}")


def parse_dependencies(file_texts):
    """Return (sorted dependency names, notes). Only the file formats listed in PARSED_BASENAMES
    (plus requirements*.txt and Dockerfile*) are read."""
    deps, notes = set(), []
    for path, text in file_texts.items():
        _parse_one(path, text, deps, notes)
    return sorted(d for d in deps if d)[:60], notes


def unsupported_manifests(paths):
    found = []
    for p in paths:
        base = posixpath.basename(p)
        if base in UNSUPPORTED_BASENAMES:
            found.append(p)
    return sorted(found)[:20]


def structure_summary(paths, complete):
    if not paths:
        return {"file_count": 0, "complete": complete}
    top = sorted({p.split("/")[0] for p in paths if "/" in p})
    exts = Counter(posixpath.splitext(p)[1].lower() for p in paths if posixpath.splitext(p)[1])
    return {
        "file_count": len(paths),
        "complete": complete,
        "top_folders": top[:15],
        "top_extensions": [e for e, _ in exts.most_common(6)],
        "has_tests": any("test" in p.lower() for p in paths),
        "has_ci": any(p.startswith(".github/workflows/") for p in paths),
        "has_docker": any(posixpath.basename(p).startswith("Dockerfile") or
                          posixpath.basename(p) in ("docker-compose.yml", "docker-compose.yaml") for p in paths),
        "has_skill_md": any(p.endswith("SKILL.md") for p in paths),
        "has_security_policy": any(posixpath.basename(p).upper() == "SECURITY.MD" for p in paths),
    }


def _clean(text):
    return text.replace("<", "&lt;").replace(">", "&gt;")


def build_evidence(description, readme, skill_text=""):
    """Evidence snippets with stable ids. The AI step may cite only these ids, and quotes must match them."""
    items = []

    def add(source, text):
        text = _clean(re.sub(r"\s+", " ", text).strip())[:400]
        if len(text) >= 12:
            items.append({"id": f"E{len(items) + 1}", "source": source, "text": text})

    add("repository description", description or "")
    for para in re.split(r"\n\s*\n", readme or "")[:16]:
        add("README.md", para)
    for para in re.split(r"\n\s*\n", skill_text or "")[:4]:
        add("SKILL.md", para)
    return items[:24]


def analyze_texts(item, readme, tree_paths, file_texts, tree_source="recursive", limits=None,
                  files_skipped=0):
    """Pure analysis over fetched texts. Used by tests and by analyze()."""
    limits = list(limits or [])
    not_documented = []
    features = extract_features(readme)
    if not features:
        not_documented.append("feature list")
    install = extract_install(readme)
    if not install:
        not_documented.append("install commands")
    deps, dep_notes = parse_dependencies(file_texts)
    if not deps:
        not_documented.append("dependency list")
    hardware = extract_hardware(readme)
    if not hardware["notes"] and not hardware["versions"]:
        not_documented.append("hardware / version requirements")
    paid = paid_api_findings(readme)

    skill = None
    skill_texts = []
    for path, text in sorted(file_texts.items()):
        if posixpath.basename(path) == "SKILL.md":
            skill_texts.append(text)
            if skill is None:
                skill = parse_skill_md(text)
                if skill:
                    skill["path"] = path

    unsupported = unsupported_manifests(tree_paths)
    if unsupported:
        limits.append(f"Unsupported manifest formats present (not parsed): {', '.join(unsupported)}")
    if files_skipped:
        limits.append(f"{files_skipped} manifest/skill file(s) not read because of the per-run file limit")
    tree_complete = tree_source == "recursive"
    if not tree_complete:
        limits.append("Only top-level files were inspected (nested folders not read).")
    complete = tree_complete and not files_skipped and not unsupported
    if not tree_paths:
        complete = False
        limits.append("No file tree available.")

    return {
        "inspection": {
            "status": "complete" if complete else "INCOMPLETE",
            "tree_source": tree_source,
            "tree_complete": tree_complete,
            "files_read": sorted(file_texts),
            "files_skipped": files_skipped,
            "unsupported_manifests": unsupported,
            "dependency_parse_notes": dep_notes,
            "limits": limits,
        },
        "verified_from": (["README"] if readme else []) + sorted(file_texts) + (["file tree"] if tree_paths else []),
        "features": features,
        "install_commands": install,
        "dependencies": deps,
        "dependency_notes": dep_notes,
        "hardware": hardware,
        "paid_apis": paid,
        "claude_skill": skill,
        "structure": structure_summary(tree_paths, complete),
        "security_checks": {
            "performed": ["GitHub metadata checks only: archived flag, fork flag, open issue count"],
            "not_performed": [
                "source-code vulnerability scan",
                "dependency CVE/advisory lookup",
                "secret or credential scanning",
                "malware or runtime behaviour analysis",
            ],
        },
        "not_documented": not_documented,
        "evidence": build_evidence(item.get("description"), readme, "\n\n".join(skill_texts)),
    }


def _select_files(tree_paths, max_files):
    skill_paths = [p for p in tree_paths if posixpath.basename(p) == "SKILL.md"][:2]
    manifest_paths = [
        p for p in tree_paths
        if posixpath.basename(p) in PARSED_BASENAMES
        or re.match(r"^requirements.*\.txt$", posixpath.basename(p))
        or posixpath.basename(p).startswith("Dockerfile")
    ]
    manifest_paths.sort(key=lambda p: (p.count("/"), p))
    candidates = []
    for p in skill_paths + manifest_paths:
        if p not in candidates:
            candidates.append(p)
    return candidates[:max_files], max(0, len(candidates) - max_files)


def analyze(client, item, readme, settings):
    """Fetch the tree and the key files, then analyze. RateLimited propagates; other errors degrade."""
    full_name = item["full_name"]
    branch = item.get("default_branch") or "main"
    limits = []
    tree_source = "recursive"
    try:
        info = client.tree_info(full_name, branch)
    except RateLimited:
        raise
    except GitHubError as err:
        log.warning("Tree unavailable for %s: %s", full_name, err)
        info = {"paths": [], "truncated": False, "available": False}

    paths = info.get("paths", [])
    if info.get("truncated"):
        limits.append("GitHub truncated the file tree (very large repository).")
        try:
            paths = client.root_listing(full_name, branch)
        except RateLimited:
            raise
        except GitHubError as err:
            log.warning("Root listing unavailable for %s: %s", full_name, err)
            paths = []
        tree_source = "root_only"
    elif not info.get("available", True) or not paths:
        tree_source = "unavailable"

    chosen, skipped = _select_files(paths, settings.get("max_detail_files", 6))
    file_texts = {}
    for path in chosen:
        try:
            text = client.file(full_name, path, settings.get("readme_max_chars", 60000))
        except RateLimited:
            raise
        except GitHubError as err:
            log.warning("File %s unavailable for %s: %s", path, full_name, err)
            limits.append(f"{path} could not be read")
            continue
        if text:
            file_texts[path] = text

    return analyze_texts(item, readme, paths, file_texts, tree_source, limits, skipped)
