# Installation Guide

Step-by-step installation for **AIPwn Guard** (`v0.7.0`, `det-rules-2026-12-13.3`) across Claude Code, OpenAI Codex CLI, OpenCode, Cursor, Hermes Agent, and Google Antigravity.

## Prerequisites

- **Node.js 20+** — powers the bundled zero-dependency offline scanner (`skills/aipwn-guard/scripts/aipwn-guard.mjs`).
- **macOS, Linux, or Windows** — `.gitattributes` enforces LF line endings so shell (`install.sh`), PowerShell (`install.ps1`), and `SHA256SUMS` work identically on fresh clones across all operating systems.

---

## Option A — Claude Code Plugin (Recommended for Claude Code)

Inside Claude Code:

```text
/plugin marketplace add AIPwn/aipwn-guard
/plugin install aipwn-guard@aipwn
```

Registers all 10 modular skills (`skills/`) and 7 slash commands (`commands/`) natively without copying files into `~/.claude/`.

---

## Option B — Universal Agent Skills CLI (`skills.sh`)

Works with Claude Code, OpenAI Codex, Cursor, OpenCode, and other Agent Skills-compatible tools:

```bash
# Interactive project install (discovers all 10 modular skills)
npx skills add AIPwn/aipwn-guard

# Global install for a specific agent
npx skills add AIPwn/aipwn-guard -a codex -g
npx skills add AIPwn/aipwn-guard -a claude-code -g
npx skills add AIPwn/aipwn-guard -a cursor
```

---

## Option C — OpenAI Codex Native `$skill-installer`

Inside an active OpenAI Codex session:

```text
$skill-installer install https://github.com/AIPwn/aipwn-guard/tree/main/skills/aipwn-guard
```

Restart Codex so it discovers the installed skill, then invoke explicitly with `$aipwn-guard` (or let Codex auto-load it contextually).

---

## Option D — Multi-Harness Copy Installer (Zero `npx`, SHA-256 Verified)

Clone the repository once and run the platform installer. The installer verifies `skills/aipwn-guard/SHA256SUMS` before copying anything, backs up pre-existing skill directories **outside** the loading path (`~/.aipwn-guard-backups/<timestamp>/`), and writes an uninstall manifest (`~/.aipwn-guard-manifests/`).

### macOS / Linux

```bash
git clone --depth 1 https://github.com/AIPwn/aipwn-guard.git
cd aipwn-guard

# Claude Code only (default: ~/.claude/skills/ + ~/.claude/commands/)
bash scripts/install.sh

# Auto-detect and install into all harnesses present on this machine
bash scripts/install.sh --all

# Or target specific harnesses explicitly
bash scripts/install.sh --agents        # OpenAI Codex / OpenCode (~/.agents/skills/)
bash scripts/install.sh --cursor        # Cursor (~/.cursor/skills/)
bash scripts/install.sh --hermes        # Hermes Agent (~/.hermes/skills/)
bash scripts/install.sh --antigravity   # Google Antigravity (~/.gemini/config/skills/)
```

### Windows (PowerShell)

```powershell
git clone --depth 1 https://github.com/AIPwn/aipwn-guard.git
cd aipwn-guard

pwsh ./scripts/install.ps1        # Claude Code (default)
pwsh ./scripts/install.ps1 -All   # Auto-detect all installed harnesses
pwsh ./scripts/install.ps1 -Agents
```

### Uninstalling Cleanly

```bash
bash scripts/install.sh --uninstall
pwsh ./scripts/install.ps1 -Uninstall
```

---

## Optional — Local Git Pre-Commit & Claude Code `PreToolUse` Hooks

```bash
# Install <15ms local Git pre-commit security gate in the current repository
node ~/.claude/skills/aipwn-guard/scripts/aipwn-guard.mjs install --git-hook

# Or install optional Claude Code PreToolUse runtime hook (~/.claude/settings.json)
node ~/.claude/skills/aipwn-guard/scripts/aipwn-guard.mjs install --claude-code
```

Remove either cleanly with `uninstall --git-hook` or `uninstall --claude-code`.

> **Boundary Reminder:** Hooks provide fast deterministic pre-checks (`allow` / `review` / `block`), but can be bypassed and never replace OS/container sandboxing.
