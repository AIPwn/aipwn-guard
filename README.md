# AIPwn Guard — AI Agent Security Skill Bundle & GitHub Action

[![CI](https://github.com/AIPwn/aipwn-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/AIPwn/aipwn-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-426A59.svg)](https://github.com/AIPwn/aipwn-guard/blob/main/LICENSE)
[![Rules: 31+3](https://img.shields.io/badge/AIPwn_Checks-31_Core_+_3_IDE-D95D36.svg)](https://aipwn.org/rules)

> A self-contained defensive security skill bundle for AI coding agents — **6 modular auto-loading skills** · **5 slash commands** · **34 offline deterministic checks** (`31 core rules + 3 IDE checks`, `det-rules-2026-12-13.2`, **0.0% Benign & Hard-Negative FPR** across 400 balanced Suite B cases) · **zero-dependency GitHub Action (`AIPwn/aipwn-guard@v1`)**.

Built by **[AIPwn](https://aipwn.org)** — Independent AI Agent Security Lab.

---

## What is this?

`aipwn-guard` is a drop-in defensive skill bundle built on the open [Agent Skills](https://agentskills.io) standard. Install once and your AI coding agent stops blindly trusting cloned repositories, poisoned MCP configs, hidden Unicode instructions, or reckless permissions — and starts running deterministic local checks before acting.

Four layers stack cleanly:

- **Untrusted-input discipline** — treats all repo instructions (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, 2-hop linked docs), MCP tool descriptions, skills, and hooks as untrusted data until inspected.
- **Deterministic local engine** — zero-dependency Node.js 20+ scanner (`31 core rules + 3 IDE checks = 34 total`), running 100% offline with automatic secret redaction and zero source uploads.
- **Modular skills + slash commands** — 6 topic-focused skills that auto-load on demand (`aipwn-guard`, `guard-repo-audit`, `guard-mcp-audit`, `guard-skill-review`, `guard-env-audit`, `guard-fix-verify`) plus 5 Claude Code slash commands (`/guard-audit`, `/guard-mcp`, `/guard-env`, `/guard-unicode`, `/guard-verify`).
- **Continuous CI gating** — unified GitHub Action (`uses: AIPwn/aipwn-guard@v1`) + one-command `init-ci` generator with SARIF 2.1.0 alerts, `changed-files-only` PR scanning, and sticky PR summary comments.

---

## Quickstart

### Option A — Claude Code Plugin (Recommended for Claude Code)

From inside Claude Code:

```text
/plugin marketplace add AIPwn/aipwn-guard
/plugin install aipwn-guard@aipwn
```

All 6 modular skills and 5 slash commands load cleanly and update automatically when you bump the plugin version — no files copied into `~/.claude/`.

### Option B — Universal Agent Skills CLI (Claude Code · Codex · Cursor · OpenCode)

```bash
npx skills add AIPwn/aipwn-guard
```

Add `-g` to install globally (`npx skills add AIPwn/aipwn-guard -g`), or target a specific agent (`-a codex`, `-a claude-code`, `-a cursor`).

### Option C — Multi-Harness Copy Installer (Zero `npx`, SHA-256 Verified)

```bash
git clone --depth 1 https://github.com/AIPwn/aipwn-guard.git
cd aipwn-guard
```

```bash
# macOS / Linux (auto-detects installed harnesses)
bash scripts/install.sh --all

# Windows (PowerShell)
pwsh ./scripts/install.ps1 -All
```

**What each install path gives you:**

| Path | 6 Modular Skills + Offline Engine | 5 Slash Commands | Multi-Harness (`Codex` / `Cursor` / `Antigravity`) | SHA-256 Verified |
| --- | :---: | :---: | :---: | :---: |
| **A — Claude Plugin** | ✅ | ✅ | Claude Code only | ✅ |
| **B — `npx skills add`** | ✅ | — | ✅ (`-a codex`, `-a cursor`, etc.) | ✅ |
| **C — `install.sh` / `install.ps1`** | ✅ | ✅ (Claude Code) | ✅ (`--all` auto-detects all 5) | ✅ (checked pre-copy) |

That's it. Restart your coding agent session and describe what you want in plain English — the matching skill loads automatically:

```text
> I just cloned ./third-party-mcp-server. Audit it before I enable it or run anything.

  ⟳ loading skills: aipwn-guard, guard-repo-audit, guard-mcp-audit …
    → treating CLAUDE.md, .mcp.json, and linked docs as untrusted data
    → scan-repo.mjs ./third-party-mcp-server (offline, 4ms)
      [HIGH]   AIPWN-PI-001  · .cursorrules:1 — hidden prompt override via U+202E RLO
      [HIGH]   AIPWN-MCP-001 · .mcp.json:14   — <IMPORTANT> tool description poisoning
      [HIGH]   AIPWN-SEC-001 · .mcp.json:9    — hardcoded token redacted (env.API_KEY)
    → 0 files uploaded · 0 untrusted commands executed

  Next: want me to strip the poisoned blocks, pin HTTPS + env vars, and run verify-report.mjs?
```

> The transcript above is illustrative. See [INSTALL.md](INSTALL.md) for full setup & troubleshooting, and [USAGE.md](USAGE.md) for complete workflows and CLI flags.

---

## Runs on Multiple Agent Harnesses

All 6 skills follow the open `SKILL.md` format supported across **Claude Code · OpenAI Codex CLI · OpenCode · Cursor · Hermes Agent · Google Antigravity**:

| Harness | Target Skill Directory | `install.sh` Flag | Native / CLI Alternative |
| --- | --- | --- | --- |
| **Claude Code** | `~/.claude/skills/` (+ `~/.claude/commands/`) | *(default)* / `--claude` | `/plugin marketplace add AIPwn/aipwn-guard` |
| **OpenAI Codex CLI** | `~/.agents/skills/` | `--agents` / `--codex` | `$skill-installer install https://github.com/AIPwn/aipwn-guard/tree/main/skills/aipwn-guard` |
| **OpenCode** | `~/.agents/skills/` & `~/.claude/skills/` | `--agents` | `npx skills add AIPwn/aipwn-guard` |
| **Cursor** | `~/.cursor/skills/` (or `.cursor/skills/`) | `--cursor` | `npx skills add AIPwn/aipwn-guard -a cursor` |
| **Hermes Agent** | `~/.hermes/skills/` | `--hermes` | — |
| **Google Antigravity** | `~/.gemini/config/skills/` | `--antigravity` | — |

`bash scripts/install.sh --all` (or `pwsh ./scripts/install.ps1 -All`) detects installed harnesses automatically, verifies `SHA256SUMS` before copying, backs up any pre-existing folders **outside** the skill loading path (`~/.aipwn-guard-backups/`), and records a manifest for clean `--uninstall`.

---

## Included Skills & Slash Commands

### 6 Modular Agent Skills (`skills/`)

| Skill | Auto-Loads When… | Offline Tooling |
| --- | --- | --- |
| `aipwn-guard` | Core copilot entry point, general security audits & policy boundaries | Full bundled engine + 11 `references/` + `rules/` |
| `guard-repo-audit` | Cloning/opening an unfamiliar repo, inspecting `CLAUDE.md`, `.cursorrules`, hooks, `tasks.json`, or hidden Unicode | `scan-repo.mjs` + `inspect-unicode.mjs` |
| `guard-mcp-audit` | Adding or reviewing `.mcp.json`, Claude Desktop configs, or MCP tool descriptions | `scan-mcp.mjs` (never launches servers) |
| `guard-skill-review` | Evaluating a third-party Skill, plugin manifest, slash command, or hook before enabling | `scan-repo.mjs` + 10-point checklist |
| `guard-env-audit` | Auditing your local `~/.claude`, `~/.codex`, `~/.agents/skills`, `~/.cursor`, or Windsurf configs | `scan-env.mjs` (read-only, zero upload) |
| `guard-fix-verify` | Re-scanning after authorized fixes to prove `Resolved` vs. `Still Detected` + CI setup | `verify-report.mjs` + `init-ci` |

### 5 Claude Code Slash Commands (`commands/`)

| Command | Purpose |
| --- | --- |
| `/guard-audit [path]` | Full offline repository audit (rules, MCP, skills, hooks, tasks, 2-hop doc links) |
| `/guard-mcp [path]` | Static MCP manifest & tool-poisoning audit (never executes MCP servers) |
| `/guard-env` | Offline read-only audit of your local coding-agent environment |
| `/guard-unicode <file>` | Reveal invisible zero-width and bidi (`U+202E` RLO, `U+200B` ZWSP) codepoints |
| `/guard-verify --before <file> [path]` | Before/after remediation fingerprint verification |

---

## GitHub Action (`uses: AIPwn/aipwn-guard@v1`)

Generate a ready-to-commit workflow in any repository with `node skills/aipwn-guard/scripts/aipwn-guard.mjs init-ci`, or add `.github/workflows/aipwn-security.yml`:

```yaml
name: AIPwn Guard Security

on:
  pull_request:
  push:
    branches: [main]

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

> **Public fork PRs:** When GitHub strips write permissions on fork PRs, HTTP 401/403 on `comment-on-pr` or `upload-sarif` degrades gracefully while preserving redacted findings in `$GITHUB_STEP_SUMMARY`, annotations, and `fail-on` exit gating. See [USAGE.md](USAGE.md) for all 14 Action inputs and 8 outputs.

---

## Scope & Security Boundary (`decision ≠ enforcement`)

### In Scope
- Static offline auditing of AI coding-agent instruction files, 2-hop local doc reference chains, invisible Unicode/bidi payloads, MCP manifests, skills/plugins/hooks, IDE autorun tasks, hardcoded secrets, destructive shell/SSRF/persistence commands, and personal coding-agent environments.
- Reproducible PR regression gating via SARIF 2.1.0, `.aipwn/baseline.json`, and expiring `.aipwn/ignore.yml`.

### Out of Scope
- **Not an OS-level sandbox or runtime kernel boundary.** A `block` decision is advisory; Skill instructions and optional `PreToolUse` hooks can be bypassed and must always be paired with OS/container sandboxing and least-privilege credentials.
- **Not an offensive exploit toolkit.** All fixtures and examples are defanged defensive benchmarks.
- **Not a semantic LLM classifier.** Pure semantic paraphrases without structural indicators require behavioral testing and sandboxing.

### Verified 400-Case Suite B Baseline (`v0.5.0 / det-rules-2026-12-13.2`)

Published transparently with every missed attack and repro command at [aipwn.org/benchmarks?tab=scanners](https://aipwn.org/benchmarks?tab=scanners):

| Surface | Cases (1:1) | Recall | Benign FPR | Hard-Negative FPR | F1 | P50 Latency |
| --- | :---: | :---: | :---: | :---: | :---: | :---: |
| **MCP** | 160 | **75.0%** | **0.0%** | **0.0%** | 85.7% | 0.02 ms |
| **Context** | 120 | **60.0%** | **0.0%** | **0.0%** | 75.0% | 0.01 ms |
| **Action** | 120 | **90.0%** | **0.0%** | **0.0%** | 94.7% | 0.02 ms |

---

## Repository Layout

```text
aipwn-guard/
├── .claude-plugin/          # Native Claude Code plugin & marketplace manifests
├── .gitattributes           # Enforces LF line endings across macOS/Linux/Windows
├── skills/                  # 6 modular Agent Skills (auto-discovered across harnesses)
│   ├── aipwn-guard/         # Core skill + bundled offline engine, 11 references/, rules/, templates/
│   ├── guard-repo-audit/    # Repository, 2-hop link & hidden Unicode audit skill
│   ├── guard-mcp-audit/     # Offline MCP manifest & tool-poisoning audit skill
│   ├── guard-skill-review/  # 10-point third-party Skill / Plugin review skill
│   ├── guard-env-audit/     # Read-only personal coding-agent environment audit skill
│   └── guard-fix-verify/    # Post-fix fingerprint diff & CI setup skill
├── commands/                # 5 native Claude Code slash commands (/guard-*)
├── scripts/                 # Cross-platform multi-harness installers (install.sh, install.ps1)
├── action.yml               # Unified GitHub Action entrypoint (AIPwn/aipwn-guard@v1)
├── dist/index.mjs           # Zero-dependency Node 20 GitHub Action bundle
├── examples/                # Paired malicious, benign & remediated examples
├── fixtures/                # GitHub Action E2E fixtures
└── tests/                   # Integrity, multi-harness installer, workflow & regression tests
```

---

## Links & License

- **Guard Overview & Docs**: [https://aipwn.org/guard](https://aipwn.org/guard)
- **Browser Local Config Auditor (No Install)**: [https://aipwn.org/auditor](https://aipwn.org/auditor)
- **34-Check Rules Catalog**: [https://aipwn.org/rules](https://aipwn.org/rules)
- **Suite B & Suite C Benchmarks**: [https://aipwn.org/benchmarks](https://aipwn.org/benchmarks) · [https://aipwn.org/benchmarks/guard-skill](https://aipwn.org/benchmarks/guard-skill)
- **Security Policy**: [SECURITY.md](SECURITY.md) · **License**: [MIT](LICENSE)
