# AIPwn Guard — GitHub Action

[![CI](https://github.com/AIPwn/guard-action/actions/workflows/ci.yml/badge.svg)](https://github.com/AIPwn/guard-action/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-426A59.svg)](https://github.com/AIPwn/guard-action/blob/main/LICENSE)
[![Rules: 31+3](https://img.shields.io/badge/AIPwn_Rules-31_Core_+_3_IDE-D95D36.svg)](https://aipwn.org/agent-security)

Offline, zero-dependency Node 20 GitHub Action for auditing **AI coding agent configurations, MCP manifests, skills, hooks, IDE tasks, and multi-file instruction chains** in Pull Requests.

Powered by [`@aipwn/guard-core` v0.3.0](https://aipwn.org/guard) (`det-rules-2026-12-13.1`, **31 core detection rules + 3 IDE config checks = 34 total**).

- **100% offline by default**: runs locally inside your GitHub Actions runner with zero external uploads and zero runtime `npm install` (pre-bundled `dist/index.mjs`).
- **PR-native developer experience**: SARIF 2.1.0 upload to GitHub Code Scanning (with safe fallback if Code Scanning is not enabled), `$GITHUB_STEP_SUMMARY`, inline PR annotations, optional **sticky PR comments**, and optional **changed-files-only** incremental scanning.
- **Zero legacy noise**: auto-loads `.aipwn/baseline.json` and expiring `.aipwn/ignore.yml` so PRs fail only on **new** findings.
- **2-hop reference-chain inspection**: follows local relative Markdown/instruction links (e.g., `CLAUDE.md → docs/setup.md`) inside repo boundaries to catch split-file indirect prompt injection.
- **Secrets redacted everywhere**: raw tokens and private keys are never echoed in SARIF, annotations, step summaries, or PR comments.

---

## Quickstart

Add `.github/workflows/aipwn-security.yml`:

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
      - uses: AIPwn/guard-action@v1
        with:
          path: "."
          fail-on: "high"
          format: "sarif"
          upload-sarif: "true"
```

---

## PR Incremental Scan + Sticky PR Comment

Ideal for large repositories: scan only files touched by the PR (plus any 2-hop local doc links they reference) and maintain a single updating summary comment on the PR.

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
      - uses: AIPwn/guard-action@v1
        with:
          changed-files-only: "true"
          comment-on-pr: "true"
          fail-on: "high"
          upload-sarif: "true"
          sarif-continue-on-error: "true"
```

> **Note on public fork PRs:** GitHub provides a read-only `GITHUB_TOKEN` on PRs opened from forks. When `comment-on-pr: "true"` or `upload-sarif: "true"` encounters HTTP 401/403, the Action logs a clear warning, keeps all findings in `$GITHUB_STEP_SUMMARY` + annotations, and still enforces `fail-on` accurately without crashing.

---

## What It Scans

| Surface | Example Paths | Key Detections |
| --- | --- | --- |
| **Agent Instructions** | `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/*`, `.codex/*` | Instruction override, invisible zero-width & bidi Unicode (`U+200B`, `U+202E`), Base64 payloads, 2-hop linked docs |
| **MCP Configurations** | `.mcp.json`, `.vscode/mcp.json`, MCP manifests | Tool description poisoning (`<IMPORTANT>`), cross-tool shadowing, plaintext remote `http://` SSE/URLs, dynamic `eval` args |
| **IDE & Hooks** | `.vscode/tasks.json`, `.claude/settings.json`, `.claude/hooks/*`, `.claude/commands/*` | `runOn: "folderOpen"` autorun tasks, wildcard `Bash(*)` allowlists, dangerous `curl \| sh` hook scripts |
| **Skills & Plugins** | `**/SKILL.md`, `plugin.json`, `.claude-plugin/plugin.json` | Malicious skill instructions, unpinned remote installers, suspicious side-effect commands |
| **Secrets & Network** | All scanned agent/MCP config files | Hardcoded API tokens (`ghp_`, `sk-`, AWS, etc.), private key blocks, cloud metadata SSRF (`169.254.169.254`) |

---

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `"."` | Repository directory or single file to scan. |
| `target` | `"all"` | Surface filter: `all`, `agent-config`, `mcp`, `skills`, or `secrets`. |
| `fail-on` | `"high"` | Minimum severity of **new** findings that fails the job: `critical`, `high`, `medium`, `low`, `info`, or `none`. |
| `changed-files-only` | `"false"` | Scan only files modified in the PR/commit (plus 2-hop local ref chains). Set `fetch-depth: 0` (or `2`) on `actions/checkout`; safely falls back to full scan if git diff is unavailable. |
| `changed-files` | `""` | Optional newline- or comma-separated explicit list of changed file paths when `changed-files-only` is `"true"`. |
| `baseline` | `""` | Path to baseline JSON (auto-loads `<path>/.aipwn/baseline.json` if present). |
| `ignore` | `""` | Path to expiring suppressions YAML (auto-loads `<path>/.aipwn/ignore.yml` if present). |
| `format` | `"sarif"` | Report format: `sarif`, `json`, `markdown`, or `html`. |
| `output` | `"aipwn-guard.sarif"` | Destination path for the generated report file. |
| `upload-sarif` | `"true"` | Upload SARIF 2.1.0 alerts to GitHub Code Scanning (`security-events: write`). |
| `sarif-continue-on-error` | `"true"` | Do not fail the workflow if GitHub Code Scanning SARIF upload fails (e.g., repos without Code Scanning enabled or fork PRs). |
| `comment-on-pr` | `"false"` | Create or update one sticky redacted summary comment on the PR (`pull-requests: write`). |
| `github-token` | `${{ github.token }}` | Token used solely for posting/updating the PR comment when `comment-on-pr` is `"true"`. |
| `summary-top` | `"5"` | Maximum number of new findings displayed in `$GITHUB_STEP_SUMMARY` and PR comments. |

## Outputs

| Output | Description |
| --- | --- |
| `exit-code` | Guard exit code (`0` pass, `1` findings >= `fail-on`, `2` configuration/runtime error). |
| `findings-count` | Total findings detected (new + baseline + suppressed). |
| `new-findings-count` | Count of new findings not covered by baseline or active suppressions. |
| `files-scanned` | Number of agent/MCP/skill/hook files scanned. |
| `rules-version` | Deterministic rule pack version used (e.g., `det-rules-2026-12-13.1`). |
| `report-file` | Path to the generated report artifact. |
| `sarif-file` | Path to the generated SARIF 2.1.0 file (empty when `format != sarif` and `upload-sarif != true`). |
| `comment-posted` | `"true"` if a sticky PR comment was created or updated, otherwise `"false"`. |

---

## Baseline & Expiring Suppressions

Adopt AIPwn Guard on existing repositories without blocking every PR on legacy findings:

- **Baseline** (`.aipwn/baseline.json`): stores stable line-independent SHA-256 finding fingerprints so only **new** risks fail CI.
- **Expiring Ignore** (`.aipwn/ignore.yml`): every suppression requires an explicit `reason` and `expires` ISO date—expired entries automatically re-activate.

```yaml
# .aipwn/ignore.yml
ignore:
  - rule: AIPWN-MCP-001
    path: configs/local-dev.mcp.json
    reason: "Approved internal mock server on private dev VLAN"
    expires: "2027-06-01"
```

---

## Security Boundary (`decision ≠ enforcement`)

AIPwn Guard is a **deterministic static analysis baseline** (`70.0%` MCP recall, `1.3%` benign FPR, `4.0%` hard-negative FPR on AIPwn's 400-case balanced corpus — published transparently at [aipwn.org/benchmarks?tab=scanners](https://aipwn.org/benchmarks?tab=scanners)).

- A clean static scan does **not** prove the absence of semantic prompt injection or novel runtime exploits.
- Pair CI scanning with OS/container sandboxing, least-privilege credentials, and the [AIPwn Guard Agent Skill](https://aipwn.org/guard) for local coding agent workflows.

---

## Ecosystem & License

- **AIPwn Guard Skill** (Claude Code, Codex, Cursor): [https://aipwn.org/guard](https://aipwn.org/guard)
- **Local Config Auditor** (Zero-upload browser tool & 34-check catalog): [https://aipwn.org/agent-security](https://aipwn.org/agent-security)
- **Open Benchmarks**: [https://aipwn.org/benchmarks](https://aipwn.org/benchmarks)
- **Source & Monorepo**: [https://github.com/AIPwn/aipwn.org](https://github.com/AIPwn/aipwn.org)
- **License**: MIT
