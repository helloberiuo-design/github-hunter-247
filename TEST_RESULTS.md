# TEST RESULTS - GITHUB HUNTER 2.1

Environment: Linux sandbox, Python 3 standard library. No network access to GitHub, Actions or Telegram.

## What was run

| Check | Command | Result |
|---|---|---|
| Full unit suite | `python -m unittest discover -s tests` | **146 tests, OK** (0 failures, 0 errors) |
| Static compilation | `python -m compileall -q hunter tests` | **OK** (no syntax errors) |
| Workflow YAML validation | PyYAML `safe_load` on all four files | **OK**: scan.yml, daily.yml, weekly.yml, audit.yml parse; triggers and jobs present |
| Workflow wiring | `CompatibilityTests` | **OK**: scan runs tests and `python -m hunter scan`; `if: always()` on the commit step; `github-hunter-db` concurrency; daily, weekly and audit run their commands |
| Secrets in source | pattern scan for GitHub PATs, Telegram bot tokens, AWS keys | **OK**: no token-shaped strings in source. The only matches are the scanner's own test patterns |
| Secrets in workflows | grep `secrets.` | Only `GITHUB_TOKEN` (built-in), `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, and the optional `AI_*` names. No values are written in the files |
| Audit output | `CompatibilityTests.test_audit_prints_presence_not_secret_values` | **OK**: prints `present: True`, never the value |

## Test counts by file

| File | Tests | Status |
|---|---|---|
| `tests/test_core.py` | 29 | OK |
| `tests/test_v2.py` | 44 | OK (2.0 AI class retired; its coverage is in the regression file) |
| `tests/test_regression_v21.py` | 73 | OK |
| **Total** | **146** | **OK** |

## Regression coverage by 2.1 item

| Item | Test class | Cases |
|---|---|---|
| 1. Paid-dependency negation and cost levels | `CostNegationTests` | 14 |
| 2. Rate-limit partial, exit code, state, `last_success_at` | `RateLimitTests` | 8 |
| 3. Telegram confirmation, missing credentials, retries, duplicates, daily/weekly exit codes | `TelegramDeliveryTests` | 15 |
| 4. Grounded AI, verbatim quotes, prompt-injection delimiters, no key leakage | `GroundedAITests` | 14 |
| 5. Truncated tree, root-only fallback, INCOMPLETE status | `TruncatedTreeTests` | 4 |
| 6. Reliability vs security, unperformed checks disclosed | `SecurityScoringTests` | 4 |
| 7. go.mod, Dockerfile, setup.py, docker-compose, unsupported manifests | `DependencyParsingTests` | 8 |
| Compatibility, audit secrets, workflow wiring | `CompatibilityTests` | 6 |

## Bugs found by the tests during this build

- Negated cost wording ("No paid API required") was flagged as paid. Fixed in `costs.py`.
- `RateLimited` could be swallowed by a generic `GitHubError` handler. Fixed in `analyzer.py` and `pipeline.py`.
- The fake GitHub clients in the older suites lacked `tree_info` and `root_listing`. They were updated to the new API.
- A notification test checked a log line instead of the returned reason. It now checks the contract.

## NOT tested (no live access)

- **GitHub REST API:** nothing was called live. Search pagination, rate-limit headers, the tree `truncated` flag and the contents endpoints are verified only against fakes that follow the documented shape.
- **GitHub Actions:** the workflows were not run on a runner. Cron timing, the commit step, the concurrency group, and whether the built-in token can push to the repo are unverified.
- **Telegram:** no message was sent. `ok: true` handling, chunking against the real API, and the 401/400/403 hint text are unverified against live responses.
- **AI provider:** no provider was called. The grounding and validation logic is tested with fake responses only.

## Verdict

The offline checks pass: the code compiles, the unit suite is green, the workflow files parse, and the secret-handling and notification-failure paths behave as designed in tests. **Live verification has not been performed.** The system is operational only after the checklist in README.md passes on a real repo.
