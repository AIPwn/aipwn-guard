# Changelog

All notable changes to `AIPwn/aipwn-guard` are documented in this file.

## [0.7.0] — 2026-12-13

### Added
- **Open-Source Engine Source of Truth (`engine/`)**: Migrated the complete zero-dependency browser-safe core (`engine/core`), Node 20+ CLI (`engine/cli`), and GitHub Action runner (`engine/action`) into this repository with reproducible verification via `node scripts/build.mjs --check`.
- **Zero-Dependency JSONC Parser (`engine/core/parsers/jsonc.mjs`)**: Lexical comment- and trailing-comma-stripping parser so `.vscode/tasks.json`, `.vscode/mcp.json`, `devcontainer.json`, and `opencode.jsonc` parse reliably without string corruption.
- **GitHub Actions AI Workflow & Devcontainer Rules (`31 + 7 = 38` checks, `det-rules-2026-12-13.3`)**:
  - `AIPWN-CFG-004` (`DEVCONTAINER_PRIVILEGED_OR_AUTORUN`)
  - `AIPWN-CI-001` (`GHA_PULL_REQUEST_TARGET_CHECKOUT`)
  - `AIPWN-CI-002` (`GHA_UNTRUSTED_PROMPT_OR_SHELL_INJECTION`)
  - `AIPWN-CI-003` (`GHA_EXCESSIVE_AGENT_PERMISSIONS`)
- **Expanded Multi-Harness Surface Discovery**: Added `.windsurf/rules/*.md`, `.clinerules/*.md`, `.roo/rules/*`, `.roorules`, `opencode.json(c)`, `.gemini/settings.json`, `.gemini/config/skills/*`, `.hermes/skills/*`, `.agents/skills/*`, `.devcontainer/devcontainer.json`, and `.github/workflows/*.yml` (`--target ci`).
- **Incremental Git Diff, Safe Auto-Fix & Pre-Commit Workflows**:
  - `aipwn-guard diff [--staged] [--base <ref>]` (incremental diff + 2-hop local reference chain scan)
  - `aipwn-guard fix [--dry-run|--write] [--unicode-only]` & `inspect-unicode.mjs --strip` (deterministic invisible/bidi Unicode stripping + `.mcp.json` hardcoded secret-to-`${ENV_VAR}` placeholder scrubbing)
  - `aipwn-guard pre-commit`, `aipwn-guard install --git-hook`, and root `.pre-commit-hooks.yaml`
- **4 New Modular Skills & 2 New Slash Commands (10 Skills + 7 Slash Commands total)**:
  - Skills: `guard-pr-diff`, `guard-ci-workflow`, `guard-supply-chain`, `guard-hardening`
  - Slash commands: `/guard-diff`, `/guard-harden` (plus `--strip` support in `/guard-unicode`)
- **3-OS Cross-Platform CI & Self-Dogfooding**: GitHub Actions matrix across `ubuntu-latest`, `macos-latest`, and `windows-latest` (testing both `install.sh` and `install.ps1`) plus `.github/workflows/self-dogfood.yml`.
- **Documentation**: Added `CONTRIBUTING.md`, `hooks/hooks.example.json`, and `docs/{architecture,multi-harness,authoring-rules,ci-hardening}.md`.

## [0.5.0] — 2026-12-13

### Added
- Refactored into a multi-harness modular Agent Skill bundle (`skills/` with 6 auto-loading skills, `commands/` with 5 Claude Code slash commands, `.claude-plugin/` marketplace & plugin manifests).
- Added cross-platform installers `scripts/install.sh` and `scripts/install.ps1` supporting Claude Code, OpenAI Codex CLI, OpenCode, Cursor, Hermes Agent, and Google Antigravity with pre-copy SHA-256 verification and backups stored outside skill directories.
- Upgraded `det-rules-2026-12-13.2` achieving `0.0%` Benign and Hard-Negative FPR across all 400 Suite B benchmark cases.
