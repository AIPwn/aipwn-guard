# Usage Guide

Concrete workflows for using **AIPwn Guard** (`v0.7.0`, `38` deterministic checks) via auto-loading Agent Skills, Claude Code slash commands, standalone offline CLI scripts, local `pre-commit` hooks, and GitHub Actions.

---

## 1. Conversational Auto-Loading (All Harnesses)

Once installed, describe what you are doing in plain English (or invoke `$aipwn-guard` in Codex):

- **Before trusting a cloned repo**: `"Audit ./new-repo before I open it or run setup scripts."` → loads `guard-repo-audit`.
- **Before enabling an MCP server**: `"Check this .mcp.json or opencode.jsonc for tool poisoning or leaked keys."` → loads `guard-mcp-audit`.
- **Before installing a third-party Skill**: `"Review ./candidate-skill against the 10-point extension checklist."` → loads `guard-skill-review`.
- **Inspecting CI workflows**: `"Audit .github/workflows for AI prompt injection or pull_request_target risks."` → loads `guard-ci-workflow`.
- **Inspecting devcontainers & supply chain**: `"Check .devcontainer/devcontainer.json and tasks.json before opening in VS Code."` → loads `guard-supply-chain`.
- **Before committing changes**: `"Run a security diff check on my uncommitted changes."` → loads `guard-pr-diff`.
- **Hardening & safe auto-fix**: `"Preview deterministic Unicode/secret fixes and set up a pre-commit gate."` → loads `guard-hardening`.
- **Auditing your own machine**: `"Audit my local Claude Code, Codex, Cursor, and Antigravity configs offline."` → loads `guard-env-audit`.
- **Verifying a security fix**: `"Verify that our patch resolved all findings from /tmp/before.json."` → loads `guard-fix-verify`.

---

## 2. Claude Code Slash Commands

| Command | Example |
| --- | --- |
| `/guard-audit` | `/guard-audit .` or `/guard-audit ./vendor-repo` |
| `/guard-diff` | `/guard-diff`, `/guard-diff --staged`, or `/guard-diff --base origin/main` |
| `/guard-mcp` | `/guard-mcp .` or `/guard-mcp .mcp.json` |
| `/guard-env` | `/guard-env` |
| `/guard-unicode` | `/guard-unicode .cursorrules` or `/guard-unicode CLAUDE.md --strip` |
| `/guard-harden` | `/guard-harden` |
| `/guard-verify` | `/guard-verify --before /tmp/before.json .` |

---

## 3. Standalone Offline CLI Commands

Replace `<skill-dir>` with your installed path (e.g. `~/.claude/skills/aipwn-guard` or `~/.agents/skills/aipwn-guard`):

```bash
# 1. Full repository audit (rules, JSONC MCP/devcontainer, skills, hooks, CI workflows & 2-hop doc links)
node <skill-dir>/scripts/scan-repo.mjs .

# 2. Incremental Git diff audit (working tree, --staged, or --base origin/main)
node <skill-dir>/scripts/aipwn-guard.mjs diff .
node <skill-dir>/scripts/aipwn-guard.mjs diff . --staged

# 3. GitHub Actions CI workflow audit only
node <skill-dir>/scripts/aipwn-guard.mjs scan . --target ci

# 4. Safe deterministic remediation (preview with --dry-run, apply with --write)
node <skill-dir>/scripts/aipwn-guard.mjs fix . --dry-run
node <skill-dir>/scripts/aipwn-guard.mjs fix . --write

# 5. Local coding-agent environment audit (~/.claude, ~/.codex, ~/.agents, ~/.cursor, ~/.gemini, OpenCode, Windsurf)
node <skill-dir>/scripts/scan-env.mjs

# 6. Invisible zero-width & bidi Unicode X-Ray (and optional --strip)
node <skill-dir>/scripts/inspect-unicode.mjs .cursorrules
node <skill-dir>/scripts/inspect-unicode.mjs .cursorrules --strip

# 7. Before / After remediation verification
node <skill-dir>/scripts/scan-repo.mjs . --format json --output /tmp/before.json
# ... apply authorized fixes ...
node <skill-dir>/scripts/verify-report.mjs --before /tmp/before.json .

# 8. Install local Git pre-commit hook or scaffold GitHub Actions workflow
node <skill-dir>/scripts/aipwn-guard.mjs install --git-hook
node <skill-dir>/scripts/aipwn-guard.mjs init-ci
```

### Exit Codes

| Exit Code | Meaning |
| :---: | --- |
| `0` | No new findings at or above `--fail-on` threshold (default: `high`). |
| `1` | One or more new findings meet or exceed `--fail-on`. |
| `2` | Invalid arguments, missing file, git error, or configuration error. |

---

## 4. GitHub Action Reference (`uses: AIPwn/aipwn-guard@v1`)

### Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `"."` | Repository directory or single file to scan. |
| `target` | `"all"` | Surface filter: `all`, `agent-config`, `mcp`, `skills`, `ci`, or `secrets`. |
| `fail-on` | `"high"` | Minimum severity of **new** findings that fails the job: `critical`, `high`, `medium`, `low`, `info`, or `none`. |
| `changed-files-only` | `"false"` | Scan only files touched in the PR/commit plus 2-hop local ref chains (requires `fetch-depth: 0` or `2`). |
| `changed-files` | `""` | Optional explicit newline/comma-separated changed file list. |
| `baseline` | `""` | Path to baseline JSON (auto-loads `<path>/.aipwn/baseline.json` if present). |
| `ignore` | `""` | Path to expiring suppressions YAML (auto-loads `<path>/.aipwn/ignore.yml` if present). |
| `format` | `"sarif"` | Report format: `sarif`, `json`, `markdown`, or `html`. |
| `output` | `"aipwn-guard.sarif"` | Destination path for generated report. |
| `upload-sarif` | `"true"` | Upload SARIF 2.1.0 alerts to GitHub Code Scanning (`security-events: write`). |
| `sarif-continue-on-error` | `"true"` | Degrade gracefully if SARIF upload is unavailable (e.g. fork PRs or disabled Code Scanning). |
| `comment-on-pr` | `"false"` | Create/update one sticky redacted summary comment on the PR (`pull-requests: write`). |
| `github-token` | `${{ github.token }}` | Token used solely for sticky PR comments when `comment-on-pr: "true"`. |
| `summary-top` | `"5"` | Maximum new findings shown in `$GITHUB_STEP_SUMMARY` and PR comments. |

### Outputs

| Output | Description |
| --- | --- |
| `exit-code` | `0` pass, `1` findings >= `fail-on`, `2` runtime/config error. |
| `findings-count` | Total findings detected (new + baseline + suppressed). |
| `new-findings-count` | Count of new findings not covered by baseline or active suppressions. |
| `files-scanned` | Number of agent/MCP/skill/hook/CI files scanned. |
| `rules-version` | Deterministic rule pack version (`det-rules-2026-12-13.3`). |
| `report-file` | Path to the generated report file. |
| `sarif-file` | Path to the generated SARIF 2.1.0 file. |
| `comment-posted` | `"true"` if a sticky PR comment was created or updated, else `"false"`. |
