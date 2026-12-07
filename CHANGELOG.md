# CHANGELOG

## 2.1 (this build)

Scope: targeted fixes and quality changes on the 2.0 codebase. No rebuild. Existing features, file layout and data formats are kept. Records move from schema 2 to schema 3, and old records are re-analyzed automatically on the next scan.

### 1. Paid-dependency detection (`hunter/costs.py`, new)

- **Problem:** a bare "paid API" pattern flagged "No paid API required" as paid. A generic API key requirement was also treated as a paid dependency.
- **Fix:** the README and description are split into clauses. Each clause is checked for negation ("no", "not", "without", "optional", "doesn't", "not required", …). Negated clauses are ignored.
- **Levels** (highest found wins): `none_detected`, `free_tier_limits`, `free_key_required`, `key_required_cost_unstated`, `paid_usage`, `paid_subscription`, `mandatory_billing`, `purchase_required`.
- **Effect on alert class:** free keys, free tiers and unstated key requirements do not move a repo out of `verified_free`. Paid usage, subscription and billing move an open-source repo to `partially_paid`. Purchase moves it to `paid`.
- **Evidence:** the triggering clause is stored in `license.cost_evidence` and shown in alerts.
- **Tests:** `CostNegationTests` (14 cases) plus license-level tests.

### 2. Rate-limit status (`hunter/main.py`, `hunter/pipeline.py`)

- **Problem:** a scan that stopped on a rate limit could look successful.
- **Fix:** `scan_outcome()` maps run stats to `success`, `partial` or `failed`, with a reason. A rate limit during search or analysis gives `partial`. The run keeps the repos it already analyzed and saves them.
- **State:** `state.json` gets `last_run_status`, `last_run_reason` (for example `GitHub rate limit stopped the run early: API rate limit exceeded, reset in 900s`), `last_partial_at`, and `consecutive_failures`. `last_success_at` is written only for a `success` run.
- **Exit codes:** 0 success, 1 failed (every search failed or an unexpected error), 2 partial.
- **Tests:** `RateLimitTests`.

### 3. Telegram delivery (`hunter/notify.py`, `hunter/main.py`)

- **Problem:** delivery was not tracked strictly enough, and missing credentials were not explicit.
- **Fix:**
  - `send_message()` returns `(ok, reason)`. `ok` is true only when Telegram answers `ok: true`. HTTP errors give hints (401 bot token rejected, 400 chat id or message rejected, 403 bot blocked).
  - `Notifier.send()` returns `True` (confirmed), `False` (failed, `last_error` set), or `None` (not configured). Undelivered text goes to `logs/outbox.txt`.
  - `Notifier.missing_reason()` names exactly which secret is missing.
  - `notified_at` is set only after confirmation. Each failure increments `notify_attempts`, which stops at 3.
  - Daily and weekly commands exit 2 unless Telegram confirms delivery, so the workflow run shows red.
  - State records `telegram_status`, `telegram_last_error` and `pending_undelivered`.
- **Behaviour change:** a daily or weekly run without Telegram secrets now fails with exit 2. In 2.0 it reported success.
- **Tests:** `TelegramDeliveryTests` (15 cases).

### 4. AI analysis (`hunter/ai_provider.py`, `hunter/analysis.py`, `hunter/usecases.py`)

- **Deterministic vs AI:** each line is tagged `files`, `inferred: <keyword>`, or `AI, grounded in <source> <id>`. The alert shows `AI analysis: GROUNDED (n claims verified)` only when grounded claims exist, and otherwise says why AI did not run.
- **Grounding:** evidence is built from the README, SKILL.md, manifests and metadata as numbered blocks (`E1`…, at most 24). Each AI claim must cite an evidence id, and its quote must appear verbatim in that block (whitespace-normalized, at least 6 characters). Failing claims are dropped and counted as `rejected`.
- **Prompt injection:** evidence is wrapped in `<evidence id source>` tags. The system prompt says to treat it as data and ignore instructions inside it. Output is parsed as JSON only, capped at 6 items and 200 characters per item, and stripped of control characters. Output is never executed or used as a URL.
- **Repo-specific use cases:** `hunter/usecases.py` maps keywords in the repo's own features, description and topics to practical use cases, and names the keyword. Category defaults are used only when nothing matches.
- **Optional and free-first:** AI is off by default. It needs `ai.enabled`, an `https://` base URL, a key and a model, all from secrets. Failures fall back to deterministic analysis, and errors log only the HTTP status code.
- **Tests:** `GroundedAITests` (14 cases). The 2.0 `AIProviderTests` class was retired because its `summarize` signature changed.

### 5. Large repositories (`hunter/github_api.py`, `hunter/analyzer.py`)

- **Problem:** a truncated GitHub tree (`truncated: true`) was treated as complete.
- **Fix:** `tree_info()` returns `{paths, truncated, available}`. When the tree is truncated, the analyzer uses `root_listing()` (top-level files only) and sets `tree_source: root_only`. The inspection status is `INCOMPLETE`, with the reason listed.
- **Status rules:** `COMPLETE` requires a recursive tree, no skipped manifests, no unsupported manifests, and a non-empty tree. Anything else is `INCOMPLETE`.
- **Reports:** the alert and full report say `Inspection: COMPLETE` or `Inspection: INCOMPLETE - <reasons>`.
- **Tests:** `TruncatedTreeTests`.

### 6. Security versus reliability (`hunter/scoring.py`, `hunter/analysis.py`)

- **Problem:** the 5-point "security" component looked like an audit.
- **Fix:** renamed to `reliability` (archived, fork and open-issue checks, all metadata). Every report shows `Security checks performed` (metadata only) and `NOT performed`: source-code vulnerability scan, dependency CVE lookup, secret scanning, malware or runtime analysis. Each alert carries `Security: real vulnerability scan NAHI hua`.
- **Compatibility:** the breakdown key changed from `security` to `reliability`. Old records still render, since report builders read only keys that exist.
- **Tests:** `SecurityScoringTests`.

### 7. Dependency analysis (`hunter/analyzer.py`)

- **Added parsing:** `go.mod` (require blocks and single lines), `Dockerfile*` (FROM base image, and pip, npm and apt install lines), `setup.py` (literal `install_requires`), `docker-compose.yml/.yaml` (image entries). Requirements `-r`/`-c` includes and URL/editable lines are reported as notes.
- **Explicit disclosure:** `Gemfile`, `pom.xml`, `build.gradle(.kts)`, `composer.json`, `pubspec.yaml`, `mix.exs`, `Pipfile`, `environment.yml` and `conanfile.txt` are listed as unsupported. Their presence makes the inspection INCOMPLETE.
- **Tests:** `DependencyParsingTests` (8 cases).

### Other changes

- `discovery.py`: records `budget_exhausted` and `search_errors` in the stats.
- `pipeline.py`: `SCHEMA_VERSION` 2 → 3. Stats carry the new counters. `run_scan()` stops analysis on `RateLimited` (it does not swallow it), and `RateLimited` is caught before the general `GitHubError` handler.
- `config/settings.json`: `project` label now `GITHUB HUNTER 2.1`. No thresholds or limits changed.
- `data/repos.json` and `data/state.json`: unchanged in format. Old repo records load fine.
- Workflows: no workflow file was edited in 2.1. The four files were validated (YAML parses, triggers and secret references checked by `CompatibilityTests` and a manual parse). Daily and weekly now surface failures through their exit codes.
- Tests: `test_core.py` and `test_v2.py` were updated to the new APIs (fake clients gained `tree_info` and `root_listing`, `send_message` tuple unpacking, the new cost labels). The retired AI class was removed from `test_v2.py`.

### Bugs found and fixed during the 2.1 work

- "No paid API required" classified as paid (see 1).
- `analyze()` could swallow `RateLimited`, because it subclasses `GitHubError` (see 2).
- A notification-failure test checked the log instead of the returned reason. It now checks the contract.
- The `send_message` retry test asserted on an always-truthy tuple. It now unpacks the tuple.

### Not changed (on purpose)

- No new dependencies. The package is still standard library only.
- No new paid services. The budget is still ₹0.
- The scan, daily and weekly cadence is the same.
