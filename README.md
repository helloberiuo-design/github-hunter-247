# GITHUB HUNTER 2.1 (zero-cost edition)

Finds free and open-source GitHub repos (Claude Skills, MCP servers, AI agents, video tools, hidden gems, new zero-star projects), verifies their license and access cost **separately**, analyzes their real files, stores history, and sends Hinglish alerts to Telegram.

**Budget: ₹0.** Runs on GitHub Actions (free for a public repo), the built-in `GITHUB_TOKEN`, a JSON file in the repo, and the free Telegram Bot API. No n8n, Zapier, paid hosting, or required AI API.

> **Status:** the code is implemented and tested offline (**146 unit tests, all passing**). It is **not verified live**. Nothing in this build has run against the real GitHub API, a real Actions runner, or a real Telegram bot. It counts as operational only after you upload it, enable the workflows, and see a successful scan, a Telegram alert, and a green daily run (checklist below).

Companion files: [CHANGELOG.md](CHANGELOG.md) (what changed in 2.1), [TEST_RESULTS.md](TEST_RESULTS.md) (what was run and what was not), [docs/TELEGRAM_SETUP.md](docs/TELEGRAM_SETUP.md).

---

## What changed in 2.1 (summary)

| Area | 2.0 | 2.1 |
|---|---|---|
| Paid-dependency detection | Bare "paid API" pattern: "No paid API required" was flagged as paid | Clause-level, negation-aware classifier. Free keys, free tiers, paid credits, subscriptions, mandatory billing and purchase are separate levels |
| Rate limits | Run could look successful | Run is `partial`, exit code 2, reason stored in `state.json`, `last_success_at` not moved |
| Telegram | "Sent" could be recorded without confirmation | Delivery counts only when Telegram answers `ok: true`. Missing secrets are named explicitly. Daily/weekly exit 2 when not delivered |
| AI | Free-text output | Grounded: each claim must cite an evidence id and quote text that appears verbatim. Repo text is untrusted data. Output labelled AI only when grounded claims survive |
| Large repos | Truncated tree treated as complete | `truncated: true` is detected, the analyzer falls back to top-level files, and the record is marked **INCOMPLETE** |
| Security | "Security" score looked like an audit | Renamed to **reliability** (metadata only). Every report lists checks **performed** and **NOT performed** |
| Dependencies | requirements, package.json, pyproject, Cargo.toml | Adds `go.mod`, `Dockerfile` (base image and install lines), `setup.py` (literal `install_requires`), `docker-compose` images, and requirements `-r`/URL notes. Unsupported manifests are listed, never silently skipped |
| Schema | 2 | 3. Old records are re-analyzed automatically on the next scan |

Full details: [CHANGELOG.md](CHANGELOG.md).

---

## Architecture

| Piece | Job | Cost |
|---|---|---|
| `.github/workflows/scan.yml` | Scan every 2 hours (`17 */2 * * *` UTC) plus a manual button | Free (public repo) |
| `.github/workflows/daily.yml` | Daily summary at 08:00 IST (`30 2 * * *` UTC) | Free |
| `.github/workflows/weekly.yml` | Weekly report, Sunday 08:30 IST (`0 3 * * 0` UTC) | Free |
| `.github/workflows/audit.yml` | Manual audit: DB, tiers, secret **presence** (never values), config | Free |
| `hunter/` (Python standard library only) | Discovery, license, cost, analysis, scoring, dedupe, alerts, reports | Free |
| GitHub REST API | Search, license, README, file tree (or top-level listing), files | Free, within limits below |
| `data/repos.json`, `data/state.json` | History, dedupe, run status (committed by the bot) | Free |
| Telegram Bot API | Alerts and summaries | Free |

All three scheduled workflows and the audit share the `github-hunter-db` concurrency group, so two writers never run at once.

### Exit codes (what the Actions tab shows)

| Code | Meaning | Where you see it |
|---|---|---|
| 0 | Success. Scan healthy, or summary confirmed by Telegram | Green run |
| 1 | Failed. Every GitHub search failed, or an unexpected error | Red run |
| 2 | Partial/incomplete. Rate limit or search budget stopped the run, or Telegram did not confirm delivery | Red run in daily/weekly if the summary was not delivered |

A scan that is partial still saves its work. It records `last_run_status: partial` and `last_run_reason` in `data/state.json`, and does not move `last_success_at`.

---

## Free-tier limits (disclosed, not promised)

- **Actions minutes:** unlimited only for a **public** repo on standard runners. Private repos get 2,000 minutes/month.
- **Scheduled runs are best-effort.** GitHub may delay them by several minutes.
- **Auto-disable:** GitHub may disable scheduled workflows in a public repo after 60 days with no activity. Check the Actions tab monthly; the bot's commits normally count.
- **Search:** about 30 requests/minute with a token. A scan uses at most 150 search calls, paced at about 2.2 s each.
- **REST core:** each analyzed repo costs about 4–7 calls (license, README, tree, up to 6 files). At most 20 analyses per run.
- **Telegram:** at most 5 alerts per scan, far below the bot limits.
- **No always-on process.** Chat commands such as `/scan_now` cannot run continuously for free. Use the Actions buttons instead.

---

## Setup (once)

1. **Create a public repo** and upload every file from the zip (or `git push` the folder).
2. **Enable Actions:** Settings → Actions → General → allow Actions, and set **Workflow permissions → Read and write**. The bot needs this to commit `data/` and `reports/`.
3. **Telegram:** follow [docs/TELEGRAM_SETUP.md](docs/TELEGRAM_SETUP.md). Add repository secrets `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` (exact names).
   - Without them, scans still run and store results, but alerts are **not delivered**. They wait in the run's log output. The scan run shows `partial`, and the daily and weekly runs fail with exit code 2 until the secrets exist. This is deliberate: a missing secret must not look like a successful delivery.
4. **GitHub token:** not needed. The built-in `GITHUB_TOKEN` is provided to each run.
5. **AI (optional, skip for ₹0):** leave `ai.enabled` as `false` in `config/settings.json`. Nothing calls an AI service. See the AI section below.
6. **First run:** Actions → **GitHub Hunter scan** → **Run workflow**.

## Verification checklist (required before calling it operational)

1. The scan run is green, and its log has `Scan finished` with `analyzed` above 0 and `RUN STATUS: SUCCESS`.
2. `data/repos.json` in the repo has entries, committed by `github-hunter-bot`. `data/state.json` shows `last_success_at` set.
3. At least one `NEW REPOSITORY DISCOVERED!` alert arrives in Telegram. Only `VERIFIED FREE` repos above 75 (hidden gems above 70) alert by default.
4. Actions → **GitHub Hunter audit** → Run workflow. The audit commits `reports/audit-*.md`. Check the expected counts and `TELEGRAM_* present: True`.
5. Actions → **GitHub Hunter daily summary** → Run workflow. It must be green. You should get a `DAILY SUMMARY` message and `reports/daily-YYYY-MM-DD.md`.
6. Actions → **GitHub Hunter weekly report** → Run workflow. It must be green. You should get a `WEEKLY REPORT` message.

Until items 1–3 pass on your own repo, treat the system as **not verified**.

---

## Commands (free, no n8n)

| You asked for | How to run it |
|---|---|
| `/activate_github_hunter` | Upload this repo and enable Actions (setup above) |
| `/scan_now` | Actions → **GitHub Hunter scan** → Run workflow |
| `/weekly_report` | Actions → **GitHub Hunter weekly report** → Run workflow |
| `/audit_system` | Actions → **GitHub Hunter audit** → Run workflow |
| Daily summary | Automatic at 08:00 IST, or Actions → **GitHub Hunter daily summary** → Run workflow |
| `/video_repos`, `/ai_skills`, `/hidden_gems` | Not separate commands. Their queries are in `config/queries.json` and appear in regular scans. Filter `reports/` and `data/repos.json` by category |
| Full report for one repo | Locally: `python -m hunter detail owner/repo` (needs the repo in the database). Alerted repos already get `reports/details/owner__repo.md` |

---

## Freedom, cost and alert class (kept separate)

**Freedom** (what the license permits):

- `open_source`: permissive (MIT, Apache-2.0, BSD, ISC, …).
- `copyleft`: GPL, AGPL, LGPL, MPL, … Free, with conditions.
- `non_commercial`: CC-BY-NC or "personal use only". **NOT open-source and NOT free for commercial use.**
- `source_available`: code visible, license not recognised. **NOT open-source.**
- `unknown`: no license detected. Reuse rights unclear.

**Access cost** (what running it may need). Read clause by clause from the README and description. A clause is ignored if it is negated ("No paid API required", "not required", "optional"):

| Level | Meaning | Example clause |
|---|---|---|
| `none_detected` | Nothing suggests a cost | "No paid API required." |
| `free_tier_limits` | A free tier with limits | "A free tier with usage limits is available." |
| `free_key_required` | A **free** key or account is needed | "A free API key is required." |
| `key_required_cost_unstated` | A key is needed; the cost is not stated | "Requires an API key." |
| `paid_usage` | Paid credits, metered or pay-as-you-go use | "Requires paid credits to run inference." |
| `paid_subscription` | A paid plan or subscription | "A paid subscription is required." |
| `mandatory_billing` | A credit card or billing account is needed | "A credit card is required to sign up." |
| `purchase_required` | A purchase or license key | "Purchase required." |

The highest level found wins, and the clause that triggered it is shown in the alert as evidence. This is a heuristic on text. It can miss a paid service or flag a free one.

**Alert class** (what the alert says):

| Class | Rule | Alert headline |
|---|---|---|
| `verified_free` | open_source, and no paid cost found | VERIFIED FREE |
| `restricted` | copyleft or non-commercial | RESTRICTED (not fully free) |
| `partially_paid` | open-source/copyleft, with a paid cost (usage, subscription, billing) | PARTIALLY PAID |
| `unverified` | source-available or unknown license | UNVERIFIED (do not assume free) |
| `paid` | purchase required | PAID |

A free API key, a free tier, or a key whose cost is not stated does **not** move a repo out of `verified_free`. Only `verified_free` is described as free, and even that is a rule-based result. Open the LICENSE file yourself.

---

## Analysis: deterministic first, AI optional

Every alert and report says where each line came from:

- **`files`**: read from the repo. Sources are the README, `SKILL.md`, manifests and the file tree.
- **`inferred: <keyword>`**: a repo-specific use case inferred from a keyword in the repo's own features, description or topics. The keyword is named, so you can judge it.
- **`AI, grounded in <source> <id>`**: produced by the optional AI provider and kept only after its quote was checked.

### Inspection status

- **COMPLETE**: the full file tree was read and every supported manifest it contains was parsed.
- **INCOMPLETE**: anything else. The reason is listed. Examples: GitHub truncated the tree (very large repo), only top-level files were read, an unsupported manifest exists, the per-run file limit skipped manifests, or there was no tree.

An INCOMPLETE record is never described as a complete inspection.

### Dependency formats

| Format | Parsed? | Notes |
|---|---|---|
| `requirements*.txt` | Yes | `-r`/`-c` includes and URL/editable lines are **listed as notes**, not followed |
| `package.json` | Yes | `dependencies` and `devDependencies`. Invalid JSON is noted |
| `pyproject.toml` | Yes | PEP 621 `dependencies` and Poetry tables |
| `Cargo.toml` | Yes | `[dependencies]` |
| `go.mod` | Yes | `require` blocks and single-line `require` |
| `setup.py` | Yes, literal only | Literal `install_requires=[...]`. A computed list is noted as not parsed |
| `Dockerfile*` | Yes | `FROM` base image, and packages from `pip`, `npm` and `apt` install lines |
| `docker-compose.yml/.yaml` | Yes | `image:` entries |
| `Gemfile`, `pom.xml`, `build.gradle(.kts)`, `composer.json`, `pubspec.yaml`, `mix.exs`, `Pipfile`, `environment.yml`, `conanfile.txt` | **No** | Listed as "Unsupported manifests (not parsed)" and the record is INCOMPLETE |

### AI (optional, off by default)

- Deterministic analysis is always produced. AI is an extra layer, and nothing requires it.
- AI runs only if **all** of these hold: `ai.enabled` is `true` in `config/settings.json`, `AI_BASE_URL` is an `https://` OpenAI-compatible endpoint, and `AI_API_KEY` and `AI_MODEL` are set as secrets.
- **Grounding:** the model receives numbered evidence blocks (`E1`, `E2`, …). Each claim must name an evidence id, and its quote must appear verbatim in that block. Claims that fail are dropped and counted as `rejected`. The record is labelled `ai+deterministic` only when at least one claim survives.
- **Prompt injection:** repo text is wrapped in `<evidence>` delimiters and the system prompt tells the model to treat it as data and ignore instructions inside it. The output is parsed as JSON only, never executed, never used as a URL, length-capped, and stripped of control characters. This reduces the risk but does not eliminate it, so every AI claim still needs a quote check.
- The project does not bundle, endorse or require any provider. Check a provider's free-tier terms yourself. A paid one is outside the ₹0 plan.
- Keys are never printed or logged. Errors log only the HTTP status code.

---

## Security and reliability (not the same thing)

- **Reliability** (5 of 100 points) comes from GitHub metadata only: not archived, not a fork, open issues at most 100. It says nothing about code safety.
- **Security checks performed:** GitHub metadata checks only.
- **Security checks NOT performed:** source-code vulnerability scan, dependency CVE/advisory lookup, secret or credential scanning, malware or runtime-behaviour analysis.

Every alert says "Security: real vulnerability scan NAHI hua". Review untrusted code before you run it.

---

## Scoring (100 points, transparent)

| Component | Max | Based on |
|---|---|---|
| Usefulness | 20 | Description, topics, README depth |
| Technical | 15 | Language, install/usage section, size |
| Documentation | 15 | README length and headings |
| Maintenance | 15 | Days since last push |
| Community | 10 | Log-scaled stars and forks (stars cannot dominate) |
| Integration | 10 | Keywords such as API, CLI, MCP, Docker, plugin |
| License | 10 | Letter A=10, B=7, D=4, C=2, E=0 |
| Reliability (metadata only) | 5 | Not archived, not a fork, open issues ≤ 100 |

Archived repos are capped at 40. Each record lists its missing evidence. Tiers: Essential, Hidden gem, Advanced, Experimental, Not recommended.

---

## Alert thresholds (configurable)

In `config/settings.json`:

```json
"alert_thresholds": {
  "verified_free": 75,
  "restricted": null,
  "partially_paid": null,
  "unverified": null,
  "paid": null
}
```

A number is the minimum score to alert for that class. `null` turns that class off. Hidden gems in the `verified_free` class use `hidden_gem_min_score` (70). Set `restricted` to `85` if you also want strong copyleft or non-commercial repos alerted.

---

## Duplicate and retry protection

- Records are keyed by lowercase owner/repo, so `Owner/Repo` and `owner/repo` are one entry.
- A repo is re-analyzed only after `refresh_days` (7), or when its record schema changes. Metadata still updates each scan.
- `notified_at` is set **only after Telegram confirms** the message. Later score changes never re-alert a repo.
- A failed delivery increments `notify_attempts`. After 3 attempts the repo stops retrying, and it stays visible in the audit as undelivered.

---

## Repo layout

```
.github/workflows/   scan.yml, daily.yml, weekly.yml, audit.yml
config/              settings.json (thresholds, limits), queries.json (search queries)
hunter/              main.py (commands, exit codes), discovery.py, pipeline.py,
                     analyzer.py (files, dependencies), costs.py (paid-dependency rules),
                     license_check.py, usecases.py, scoring.py, analysis.py (Hinglish text),
                     ai_provider.py (optional, grounded), notify.py (Telegram),
                     reports.py, database.py, github_api.py, logger.py, config.py
data/                repos.json (history), state.json (run status)
reports/             daily/weekly/audit reports; details/ holds per-repo reports
tests/               test_core.py, test_v2.py, test_regression_v21.py (146 offline tests)
docs/TELEGRAM_SETUP.md
CHANGELOG.md, TEST_RESULTS.md
```

---

## Testing

```
python -m unittest discover -s tests -v
python -m compileall -q hunter tests
```

`test_regression_v21.py` covers every 2.1 change: negation and cost levels, rate-limit partial status and exit code, unconfirmed and missing Telegram delivery, daily and weekly exit codes, retry limits and duplicate suppression, grounded AI with verbatim quote checks and injection delimiters, truncated trees, the reliability/security split, dependency parsing for each supported format, unsupported-manifest disclosure, old-schema compatibility, audit secret handling, and workflow wiring. All tests run offline. See [TEST_RESULTS.md](TEST_RESULTS.md).

---

## Known limitations

- **Not verified live.** Nothing has run against the real GitHub API, the Actions runner, or Telegram. The checklist above is the verification.
- **Cost detection is a text heuristic.** It works clause by clause and handles common negations, but it can miss a paid service described in unusual words, or flag a free one.
- **AI is grounded, not verified.** A quote can be real and still support a wrong or overstated claim. AI is off by default and no provider is tested live.
- **Tree truncation falls back to top-level files.** A truncated repo is INCOMPLETE and nested manifests are not read.
- **Unsupported manifests are disclosed, not parsed:** Gemfile, pom.xml, Gradle, composer.json, pubspec.yaml, mix.exs, Pipfile, environment.yml, conanfile.txt.
- **Partial dependency parsing:** `-r` includes are not followed, `setup.py` must use a literal list, Dockerfile installs are read from single lines.
- **Reliability is not security.** There is no source-code, dependency-CVE or secret scan.
- **Undelivered alerts** are not committed to the repo. They are printed in the scan log and counted in `state.json` (`pending_undelivered`), and the next run retries them.
- **No chat-command listener** (typing `/scan_now` in Telegram). That needs an always-on process.
- **Feature lists** come only from README sections named like "Features" (plus install lines). Other repos show "not documented".
- **Schedules are not exact** (see free-tier limits).

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| Actions fails at "Commit" with a permission error | Settings → Actions → Workflow permissions → Read and write |
| Scan is red with "every GitHub search failed" | GitHub or the network is down, or the run was blocked. Re-run later, and check the log |
| Scan is `partial`: "GitHub rate limit stopped the run early" | Normal under heavy use. The next run resumes. `last_success_at` is not moved by partial runs |
| Daily or weekly run is red (exit 2), "NOT delivered" | Telegram secrets are missing or wrong. The log names the missing one. Fix the secret and re-run |
| No Telegram messages | Check the secret names are exactly `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`; see [docs/TELEGRAM_SETUP.md](docs/TELEGRAM_SETUP.md) |
| Scheduled runs missing | Actions → re-enable the scheduled workflows (they may be disabled after 60 days without activity) |
| Upgrading from 2.0 or 1.0 | Records are on schema 2 or lower. They are re-analyzed on the next scan under the 2.1 rules |
