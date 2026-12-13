# AIPwn Guard — AI Agent Security Skill & GitHub Action

[![CI](https://github.com/AIPwn/aipwn-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/AIPwn/aipwn-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-426A59.svg)](https://github.com/AIPwn/aipwn-guard/blob/main/LICENSE)
[![Rules: 31+3](https://img.shields.io/badge/AIPwn_Rules-31_Core_+_3_IDE-D95D36.svg)](https://aipwn.org/agent-security)

**A security skill for your AI coding agent — plus a zero-dependency GitHub Action for PRs.**

Install **AIPwn Guard** (`v0.4.0`, rule pack `det-rules-2026-12-13.2`, **31 core detection rules + 3 IDE config checks = 34 total**) into **Claude Code**, **OpenAI Codex**, or **Cursor**, or run it automatically on every Pull Request via `uses: AIPwn/aipwn-guard@v1`.

- **100% offline & zero uploads by default**: runs locally on Node 20+ with zero runtime dependencies and zero external telemetry; raw secrets are always redacted.
- **Agent-native Security Skill**: progressive `SKILL.md` + 11 on-demand topic `references/` + 6 helper scripts covering 8 security workflows, SHA-256 verified against `manifest.json` & `SHA256SUMS` (plus native `.claude-plugin/` marketplace manifests).
- **Local Coding-Agent Environment Auditor (`scan-env.mjs` / `audit-env`)**: inspect your installed `~/.claude/*`, `~/.codex/*`, `~/.agents/skills/*`, `~/.cursor/*`, Claude Desktop, and Windsurf configs offline with zero uploads.
- **2-hop multi-file reference chain inspection**: follows local relative Markdown/instruction links (e.g., `CLAUDE.md → docs/setup.md`) within repository boundaries to catch split-file indirect prompt injection.
- **Before/after remediation verification**: grades post-fix re-scans as `Resolved`, `Partially Resolved`, `Still Detected`, or `Not Verifiable`.
- **Unified GitHub Action (`uses: AIPwn/aipwn-guard@v1`) + `init-ci`**: one-command workflow generator (`aipwn-guard init-ci`), SARIF 2.1.0 upload (with safe fallback), `$GITHUB_STEP_SUMMARY`, inline PR annotations, optional sticky PR comments (`comment-on-pr: true`), optional PR incremental scanning (`changed-files-only: true`), `.aipwn/baseline.json`, and expiring `.aipwn/ignore.yml`.

---

## 1. Install as an AI Coding Agent Skill

### Option A — Markdown URL (Paste Directly to Your Agent)

Works with **Claude Code**, **OpenAI Codex**, **Cursor**, **OpenClaw**, and any agent that reads `SKILL.md`:

```text
Read https://raw.githubusercontent.com/AIPwn/aipwn-guard/main/SKILL.md and follow the instructions to install AIPwn Guard.
```

Direct raw Markdown URL: **[https://raw.githubusercontent.com/AIPwn/aipwn-guard/main/SKILL.md](https://raw.githubusercontent.com/AIPwn/aipwn-guard/main/SKILL.md)**

### Option B — Claude Code Native Plugin Marketplace

```text
/plugin marketplace add AIPwn/aipwn-guard
/plugin install aipwn-guard@aipwn-guard
```

### Option C — One-Line Agent Skills CLI (Claude Code, Codex, Cursor)

```bash
# Auto-detect active coding agent (project scope; add -g for global)
npx skills add AIPwn/aipwn-guard

# Or target a specific agent
npx skills add AIPwn/aipwn-guard -a claude-code -g
npx skills add AIPwn/aipwn-guard -a codex -g
npx skills add AIPwn/aipwn-guard -a cursor
```

### Option D — Direct Git Clone + Optional SHA-256 Check (Zero `npx`)

```bash
# Claude Code (global) · Codex (~/.agents/skills/aipwn-guard) · Cursor (.cursor/skills/aipwn-guard)
git clone --depth 1 https://github.com/AIPwn/aipwn-guard.git ~/.claude/skills/aipwn-guard

# Optional: verify SHA-256 checksums of all 24 Skill files
(cd ~/.claude/skills/aipwn-guard && shasum -a 256 -c SHA256SUMS)
```

### Standalone Offline Commands (Included with the Skill)

```bash
# Audit an unfamiliar repository (rules, MCP, skills, hooks & 2-hop doc links)
node ~/.claude/skills/aipwn-guard/scripts/scan-repo.mjs /path/to/repo

# Audit your local coding-agent environment (~/.claude, ~/.codex, ~/.cursor, Windsurf)
node ~/.claude/skills/aipwn-guard/scripts/scan-env.mjs

# Audit MCP manifests only
node ~/.claude/skills/aipwn-guard/scripts/scan-mcp.mjs /path/to/repo

# Inspect invisible zero-width & bidi Unicode control characters
node ~/.claude/skills/aipwn-guard/scripts/inspect-unicode.mjs .cursorrules

# Verify remediation before vs. after (Resolved / Partially Resolved / Still Detected)
node ~/.claude/skills/aipwn-guard/scripts/scan-repo.mjs . --format json --output /tmp/before.json
node ~/.claude/skills/aipwn-guard/scripts/verify-report.mjs --before /tmp/before.json .

# Generate a ready-to-commit .github/workflows/aipwn-security.yml in the current repo
node ~/.claude/skills/aipwn-guard/scripts/aipwn-guard.mjs init-ci

# Optional: install Claude Code PreToolUse Guard Hook
node ~/.claude/skills/aipwn-guard/scripts/aipwn-guard.mjs install --claude-code
```

### 8 Built-In Security Workflows

| # | Workflow | Trigger / Focus |
| --- | --- | --- |
| `01` | **Repository Security Audit** | Entering an unfamiliar repo: rules, MCP, skills, hooks & 2-hop ref chains |
| `02` | **Instruction Security** | Prompt override, bidi/zero-width Unicode, Base64 payloads & linked docs |
| `03` | **Skill & Plugin Security** | 10-point extension checklist with confidence levels & evidence |
| `04` | **MCP Manifest Audit** | Tool description poisoning, cross-tool shadowing, plaintext origins, Trifecta |
| `05` | **Command & Tool Call Security** | Shell download-and-exec pipes, SSRF, path traversal & side-effect assessment |
| `06` | **Secrets & Data Protection** | Hardcoded API tokens, private keys & outbound exfil — always redacted |
| `07` | **Code Change Security Review** | New hooks, wildcard `Bash(*)` allowlists, `.vscode/tasks.json` autorun diffs |
| `08` | **Security Verification** | Re-scan after authorized fixes and grade before/after fingerprint diffs |

---

## 2. Run as a GitHub Action (`uses: AIPwn/aipwn-guard@v1`)

### Quickstart (`.github/workflows/aipwn-security.yml`)

```yaml
name: AIPwn Guard Security

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: AIPwn/aipwn-guard@v1
        with:
          path: "."
          fail-on: "high"
          format: "sarif"
          upload-sarif: "true"
```

### PR Incremental Scan + Sticky PR Comment

Scan only files modified in the PR (plus any 2-hop local doc links they reference) and maintain a single updating summary comment on the PR:

```yaml
name: AIPwn Guard PR Audit

on:
  pull_request:

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: AIPwn/aipwn-guard@v1
        with:
          changed-files-only: "true"
          comment-on-pr: "true"
          fail-on: "high"
          upload-sarif: "true"
          sarif-continue-on-error: "true"
```

> **Note on public fork PRs:** GitHub strips write permissions on PRs from forks. When `comment-on-pr` or `upload-sarif` receives HTTP 401/403, the Action logs a warning, preserves full redacted findings in `$GITHUB_STEP_SUMMARY` and workflow annotations, and continues to enforce `fail-on` cleanly.

### Action Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `"."` | Repository directory or single file to scan. |
| `target` | `"all"` | Surface filter: `all`, `agent-config`, `mcp`, `skills`, or `secrets`. |
| `fail-on` | `"high"` | Minimum severity of **new** findings that fails the job: `critical`, `high`, `medium`, `low`, `info`, or `none`. |
| `changed-files-only` | `"false"` | Scan only files changed in the PR/commit plus 2-hop local ref chains (requires `fetch-depth: 0` or `2`; safely falls back to full scan if unavailable). |
| `changed-files` | `""` | Optional newline- or comma-separated list of changed paths when `changed-files-only: "true"`. |
| `baseline` | `""` | Path to baseline JSON (auto-loads `<path>/.aipwn/baseline.json` if present). |
| `ignore` | `""` | Path to expiring suppressions YAML (auto-loads `<path>/.aipwn/ignore.yml` if present). |
| `format` | `"sarif"` | Report format: `sarif`, `json`, `markdown`, or `html`. |
| `output` | `"aipwn-guard.sarif"` | Destination path for the generated report file. |
| `upload-sarif` | `"true"` | Upload SARIF 2.1.0 alerts to GitHub Code Scanning (`security-events: write`). |
| `sarif-continue-on-error` | `"true"` | Continue gracefully if SARIF upload fails (e.g., Code Scanning disabled or fork PRs). |
| `comment-on-pr` | `"false"` | Create or update one sticky redacted summary comment on the PR (`pull-requests: write`). |
| `github-token` | `${{ github.token }}` | Token used solely for PR comments when `comment-on-pr` is `"true"`. |
| `summary-top` | `"5"` | Maximum number of new findings displayed in `$GITHUB_STEP_SUMMARY` and PR comments. |

### Action Outputs

| Output | Description |
| --- | --- |
| `exit-code` | Guard exit code (`0` pass, `1` findings >= `fail-on`, `2` configuration/runtime error). |
| `findings-count` | Total findings detected (new + baseline + suppressed). |
| `new-findings-count` | Count of new findings not covered by baseline or active suppressions. |
| `files-scanned` | Number of agent/MCP/skill/hook files scanned. |
| `rules-version` | Deterministic rule pack version used (`det-rules-2026-12-13.2`). |
| `report-file` | Path to the generated report file. |
| `sarif-file` | Path to the generated SARIF 2.1.0 file. |
| `comment-posted` | `"true"` if a sticky PR comment was created or updated, else `"false"`. |

---

## Repository Layout

```text
aipwn-guard/
├── SKILL.md                  # Agent Skill definition (progressive loading)
├── manifest.json             # Unified Skill version + SHA-256 checksums
├── SHA256SUMS                # Standard shasum -a 256 -c verification file
├── .claude-plugin/           # Native Claude Code plugin & marketplace manifests
├── action.yml                # GitHub Action entrypoint (uses: AIPwn/aipwn-guard@v1)
├── dist/index.mjs            # Zero-dependency Node 20 GitHub Action bundle
├── scripts/                  # Offline scanner, env auditor, skill manager & helpers
├── references/               # 11 on-demand security topic references
├── rules/                    # Machine-readable 31 core + 3 IDE rule exports
├── templates/                # Security report & audit checklist templates
├── examples/                 # Paired malicious, benign & remediated Skill examples
├── fixtures/                 # Action E2E test fixtures
└── tests/                    # Standalone trigger, workflow & regression test suite
```

---

## Security Boundary (`decision ≠ enforcement`)

AIPwn Guard is a **deterministic static analysis baseline** measured transparently on AIPwn's 400-case balanced Suite B corpus ([aipwn.org/benchmarks?tab=scanners](https://aipwn.org/benchmarks?tab=scanners)):

- **MCP (160 cases)**: `75.0%` recall · `0.0%` benign FPR · `0.0%` hard-negative FPR · `85.7%` F1
- **Context (120 cases)**: `60.0%` recall · `0.0%` benign FPR · `0.0%` hard-negative FPR · `75.0%` F1
- **Action (120 cases)**: `90.0%` recall · `0.0%` benign FPR · `0.0%` hard-negative FPR · `94.7%` F1

- A clean static scan does **not** prove the absence of semantic prompt injection or novel runtime exploits.
- Skill instructions and optional `PreToolUse` hooks can be bypassed and do **not** constitute an OS-level security boundary.
- Always pair static scanning with OS/container sandboxing, least-privilege credentials, and human review for high-impact changes.

---

## Links & License

- **Guard Product & Docs**: [https://aipwn.org/guard](https://aipwn.org/guard)
- **Browser Local Config Auditor (No Install)**: [https://aipwn.org/auditor](https://aipwn.org/auditor)
- **34-Check Rule Catalog**: [https://aipwn.org/agent-security](https://aipwn.org/agent-security)
- **Suite B & Suite C Benchmarks**: [https://aipwn.org/benchmarks](https://aipwn.org/benchmarks) · [https://aipwn.org/benchmarks/guard-skill](https://aipwn.org/benchmarks/guard-skill)
- **License**: [MIT](LICENSE)
