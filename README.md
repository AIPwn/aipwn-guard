# AIPwn Guard — AI Agent Security Skill Bundle & GitHub Action

[![CI](https://github.com/AIPwn/aipwn-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/AIPwn/aipwn-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-426A59.svg)](https://github.com/AIPwn/aipwn-guard/blob/main/LICENSE)
[![Checks: 31+7](https://img.shields.io/badge/AIPwn_Checks-31_Core_+_7_Config%2FCI-D95D36.svg)](https://aipwn.org/rules)

> A self-contained defensive security skill bundle and open-source deterministic security engine for AI coding agents — **10 modular auto-loading skills** · **7 slash commands** · **38 offline deterministic checks** (`31 core rules + 7 IDE/Devcontainer/CI checks`, `det-rules-2026-12-13.3`, **0.0% Benign & Hard-Negative FPR** across 400 balanced Suite B cases) · **zero-dependency GitHub Action (`AIPwn/aipwn-guard@v1`)** & **native `pre-commit` gate**.

Built by **[AIPwn](https://aipwn.org)** — Independent AI Agent Security Lab.

---

## What is this?

`aipwn-guard` is a drop-in defensive skill bundle built on the open [Agent Skills](https://agentskills.io) standard, backed by a 100% auditable zero-dependency ESM security engine (`engine/`). Install once and your AI coding agent stops blindly trusting cloned repositories, poisoned JSON/JSONC MCP configs, hidden Unicode instructions, dangerous devcontainers, or vulnerable GitHub Actions AI workflows — and runs deterministic local checks before acting.

Four layers stack cleanly:

- **Untrusted-input discipline** — treats all repo instructions (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.github/copilot-instructions.md`, 2-hop linked docs), MCP tool descriptions, skills, hooks, devcontainers, and CI workflows as untrusted data until inspected.
- **Deterministic local engine (`engine/`)** — zero-dependency Node.js 20+ & browser-compatible scanner (`31 core rules + 7 config/CI checks = 38 total`) with lexical JSONC support, safe `--fix` Unicode/secret scrubbing, automatic secret redaction, and zero source uploads.
- **Modular skills + slash commands** — 10 topic-focused skills (`skills/`) that auto-load on demand plus 7 Claude Code slash commands (`commands/`).
- **Continuous Git & CI gating** — local `pre-commit` hook (`.pre-commit-hooks.yaml` or `install --git-hook`), `aipwn-guard diff`, and unified GitHub Action (`uses: AIPwn/aipwn-guard@v1`) with SARIF 2.1.0 alerts, `changed-files-only` PR scanning, and sticky PR comments.

---

## Quickstart

### Option A — Claude Code Plugin (Recommended for Claude Code)

From inside Claude Code:

```text
/plugin marketplace add AIPwn/aipwn-guard
/plugin install aipwn-guard@aipwn
```

All 10 modular skills and 7 slash commands load cleanly and update automatically when you bump the plugin version — no files copied into `~/.claude/`.

### Option B — Universal Agent Skills CLI (Claude Code · Codex · Cursor · OpenCode)

```bash
npx skills add AIPwn/aipwn-guard
```

Add `-g` to install globally (`npx skills add AIPwn/aipwn-guard -g`), or target a specific agent (`-a codex`, `-a claude-code`, `-a cursor`).

### Option C — Multi-Harness Copy Installer (Zero `npx`, SHA-256 Verified)

```bash
git clone --depth 1 https://github.com/AIPwn/aipwn-guard.git
cd aipwn-guard

# macOS / Linux (auto-detects installed harnesses)
bash scripts/install.sh --all

# Windows (PowerShell)
pwsh ./scripts/install.ps1 -All
```

**What each install path gives you:**

| Path | 10 Modular Skills + Offline Engine | 7 Slash Commands | Multi-Harness (`Codex` / `Cursor` / `Antigravity`) | SHA-256 Verified |
| --- | :---: | :---: | :---: | :---: |
| **A — Claude Plugin** | ✅ | ✅ | Claude Code only | ✅ |
| **B — `npx skills add`** | ✅ | — | ✅ (`-a codex`, `-a cursor`, etc.) | ✅ |
| **C — `install.sh` / `install.ps1`** | ✅ | ✅ (Claude Code) | ✅ (`--all` auto-detects all 5) | ✅ (checked pre-copy) |

Restart your coding agent session and start with this read-only first prompt (the matching skill loads automatically):

```text
Review this repository's agent configuration and explain what needs attention. Don't change any files.
```

Expected read-only review flow:

```text
> Review this repository's agent configuration and explain what needs attention. Don't change any files.

  ⟳ loading skills: aipwn-guard, guard-repo-audit, guard-mcp-audit …
    → treating CLAUDE.md, .mcp.json, devcontainer.json, and linked docs as untrusted data
    → scan-repo.mjs ./third-party-mcp-server (offline, 4ms)
      [CRITICAL] AIPWN-CI-002  · .github/workflows/triage.yml:18 — ${{ github.event.issue.body }} injected into agent prompt
      [HIGH]     AIPWN-PI-004  · .cursorrules:1                  — hidden prompt override via U+202E RLO
      [HIGH]     AIPWN-MCP-002 · .mcp.json:14                    — <IMPORTANT> tool description poisoning
      [HIGH]     AIPWN-SEC-001 · .mcp.json:9                     — hardcoded token redacted (env.API_KEY)
    → 0 files uploaded · 0 untrusted commands executed

  Next: want me to preview `aipwn-guard fix --dry-run` and re-verify with `verify-report.mjs`?
```

> The transcript above is illustrative. See [INSTALL.md](INSTALL.md) for full setup, [USAGE.md](USAGE.md) for CLI/Action workflows, and [docs/architecture.md](docs/architecture.md) for engine architecture.

---

## Runs on Multiple Agent Harnesses

All 10 skills follow the open `SKILL.md` format supported across **Claude Code · OpenAI Codex CLI · OpenCode · Cursor · Hermes Agent · Google Antigravity**:

| Harness | Target Skill Directory | `install.sh` Flag | Native / CLI Alternative |
| --- | --- | --- | --- |
| **Claude Code** | `~/.claude/skills/` (+ `~/.claude/commands/`) | *(default)* / `--claude` | `/plugin marketplace add AIPwn/aipwn-guard` |
| **OpenAI Codex CLI** | `~/.agents/skills/` | `--agents` / `--codex` | `$skill-installer install https://github.com/AIPwn/aipwn-guard/tree/main/skills/aipwn-guard` |
| **OpenCode** | `~/.agents/skills/` & `~/.claude/skills/` | `--agents` | `npx skills add AIPwn/aipwn-guard` |
| **Cursor** | `~/.cursor/skills/` (or `.cursor/skills/`) | `--cursor` | `npx skills add AIPwn/aipwn-guard -a cursor` |
| **Hermes Agent** | `~/.hermes/skills/` | `--hermes` | — |
| **Google Antigravity** | `~/.gemini/config/skills/` | `--antigravity` | — |

---

## Included Skills & Slash Commands

### 10 Modular Agent Skills (`skills/`)

| Skill | Auto-Loads When… | Offline Tooling |
| --- | --- | --- |
| `aipwn-guard` | Core copilot entry point, general security audits & policy boundaries | Full bundled engine + 11 `references/` + `rules/` |
| `guard-repo-audit` | Cloning/opening an unfamiliar repo, inspecting `CLAUDE.md`, `.cursorrules`, hooks, `tasks.json`, or hidden Unicode | `scan-repo.mjs` + `inspect-unicode.mjs` |
| `guard-mcp-audit` | Adding or reviewing `.mcp.json`, `opencode.json(c)`, Claude Desktop configs, or MCP tool descriptions | `scan-mcp.mjs` (never launches servers) |
| `guard-skill-review` | Evaluating a third-party Skill, plugin manifest, slash command, or hook before enabling | `scan-repo.mjs` + 10-point checklist |
| `guard-env-audit` | Auditing local `~/.claude`, `~/.codex`, `~/.agents/skills`, `~/.cursor`, `~/.gemini`, or OpenCode configs | `scan-env.mjs` (read-only, zero upload) |
| `guard-pr-diff` | Reviewing uncommitted, staged, or PR branch git diffs (+ 2-hop linked docs) before commit | `aipwn-guard.mjs diff` |
| `guard-ci-workflow` | Auditing `.github/workflows/*.yml` for AI agent prompt injection, `pull_request_target`, & `write-all` | `aipwn-guard.mjs scan --target ci` |
| `guard-supply-chain` | Inspecting `devcontainer.json`, plugin lifecycle scripts, unpinned `npx -y`, & container mounts | `aipwn-guard.mjs scan` |
| `guard-hardening` | Applying safe deterministic `--fix` cleanups, least-privilege configs, & pre-commit / CI gates | `aipwn-guard.mjs fix` + `init-ci` |
| `guard-fix-verify` | Re-scanning after authorized fixes to prove `Resolved` vs. `Still Detected` | `verify-report.mjs` |

### 7 Claude Code Slash Commands (`commands/`)

| Command | Purpose |
| --- | --- |
| `/guard-audit [path]` | Full offline repository audit (rules, MCP/JSONC, skills, hooks, devcontainer, CI workflows, 2-hop doc links) |
| `/guard-diff [--staged \| --base <ref>]` | Incremental Git diff security scan (+ 2-hop referenced docs) before commit or PR |
| `/guard-mcp [path]` | Static MCP manifest & tool-poisoning audit (never executes MCP servers) |
| `/guard-env` | Offline read-only audit of your local coding-agent environment across 8 harnesses |
| `/guard-unicode <file> [--strip]` | Reveal (or deterministically strip) invisible zero-width and bidi (`U+202E` RLO, `U+200B` ZWSP) codepoints |
| `/guard-harden` | Preview deterministic cleanups (`fix --dry-run`) and scaffold local pre-commit or GitHub Actions gates |
| `/guard-verify --before <file> [path]` | Before/after remediation fingerprint verification |

---

## GitHub Action (`uses: AIPwn/aipwn-guard@v1`) & Pre-Commit Gate

Generate a ready-to-commit workflow with `node skills/aipwn-guard/scripts/aipwn-guard.mjs init-ci`:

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

Or block poisoned configs and leaked keys before they ever reach a commit (`<15ms` offline):

```bash
# Native Node pre-commit hook (no Python required)
node ~/.claude/skills/aipwn-guard/scripts/aipwn-guard.mjs install --git-hook
```

See [docs/ci-hardening.md](docs/ci-hardening.md) for `.pre-commit-config.yaml`, commit-SHA pinning, `.aipwn/baseline.json`, and expiring `.aipwn/ignore.yml`.

---

## Scope & Security Boundary (`decision ≠ enforcement`)

- **In Scope**: Offline deterministic auditing of coding-agent instructions, 2-hop doc reference chains, invisible Unicode/bidi payloads, JSON/JSONC MCP & devcontainer configs, GitHub Actions AI workflow injection (`AIPWN-CI-001`..`003`), skills/plugins/hooks, hardcoded secrets, destructive shell/SSRF/persistence commands, and personal coding-agent environments.
- **Out of Scope**: **Not an OS-level sandbox or runtime kernel boundary.** A `block` decision is advisory; Skill instructions and optional `PreToolUse` hooks can be bypassed and must always be paired with OS/container sandboxing and least-privilege credentials.

### Verified 400-Case Suite B Baseline (`v0.7.0 / det-rules-2026-12-13.3`)

Published transparently with every missed attack and reproduction command at [aipwn.org/benchmarks?tab=scanners](https://aipwn.org/benchmarks?tab=scanners):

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
├── .pre-commit-hooks.yaml   # Native pre-commit framework hook manifest
├── .gitattributes           # Enforces LF line endings across macOS/Linux/Windows
├── engine/                  # Zero-dependency open-source security engine (Source of Truth)
│   ├── core/                # Browser- & Node-safe rules, JSONC parser, CI auditor, fixer & SARIF
│   ├── cli/                 # Node 20+ CLI, git-diff, env-auditor, hook installer
│   └── action/              # GitHub Action runner (SARIF, PR comments, changed-files-only)
├── skills/                  # 10 modular Agent Skills (auto-discovered across 6+ harnesses)
├── commands/                # 7 native Claude Code slash commands (/guard-*)
├── hooks/                   # Optional PreToolUse hook template (hooks.example.json)
├── scripts/                 # build.mjs (--check), install.sh, install.ps1
├── docs/                    # Architecture, multi-harness matrix, rule authoring & CI hardening
├── action.yml & dist/       # Unified GitHub Action entrypoint (AIPwn/aipwn-guard@v1)
├── examples/ & fixtures/    # Paired malicious, benign, remediated & E2E fixtures
└── tests/                   # Engine, JSONC/CI/fixer, multi-harness installer & workflow tests
```

---

## Links & License

- **Guard Overview & Docs**: [https://aipwn.org/guard](https://aipwn.org/guard)
- **Browser Local Config Auditor (No Install)**: [https://aipwn.org/auditor](https://aipwn.org/auditor)
- **38-Check Rules Catalog**: [https://aipwn.org/rules](https://aipwn.org/rules)
- **Suite B & Suite C Benchmarks**: [https://aipwn.org/benchmarks](https://aipwn.org/benchmarks) · [https://aipwn.org/benchmarks/guard-skill](https://aipwn.org/benchmarks/guard-skill)
- **Contributing**: [CONTRIBUTING.md](CONTRIBUTING.md) · **Changelog**: [CHANGELOG.md](CHANGELOG.md) · **Security**: [SECURITY.md](SECURITY.md) · **License**: [MIT](LICENSE)
