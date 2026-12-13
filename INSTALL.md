# Installation Guide

Step-by-step installation for **AIPwn Guard** (`v0.5.0`, `det-rules-2026-12-13.2`) across Claude Code, OpenAI Codex CLI, OpenCode, Cursor, Hermes Agent, and Google Antigravity.

## Prerequisites

- **Node.js 20+** — powers the bundled zero-dependency offline scanner (`skills/aipwn-guard/scripts/aipwn-guard.mjs`).
- **macOS, Linux, or Windows** — `.gitattributes` enforces LF line endings so shell (`install.sh`) and PowerShell (`install.ps1`) scripts work cleanly on fresh clones across all platforms.

---

## Option A — Claude Code Plugin (Recommended for Claude Code)

Inside Claude Code:

```text
/plugin marketplace add AIPwn/aipwn-guard
/plugin install aipwn-guard@aipwn
```

This registers all 6 modular skills (`skills/`) and 5 slash commands (`commands/`) natively without copying files into `~/.claude/`.

---

## Option B — Universal Agent Skills CLI (`skills.sh`)

Works with Claude Code, OpenAI Codex, Cursor, OpenCode, and other Agent Skills-compatible tools:

```bash
# Interactive project install (prompts to select skills and target agents)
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

Restart Codex so it discovers the installed skill, then invoke explicitly with `$aipwn-guard` (or let Codex auto-load it when auditing repos/MCP configs).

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

# Claude Code only (default)
pwsh ./scripts/install.ps1

# Auto-detect all installed harnesses
pwsh ./scripts/install.ps1 -All

# Target Codex / OpenCode specifically
pwsh ./scripts/install.ps1 -Agents
```

### Uninstalling Cleanly

```bash
# macOS / Linux
bash scripts/install.sh --uninstall

# Windows (PowerShell)
pwsh ./scripts/install.ps1 -Uninstall
```

---

## Optional — Claude Code `PreToolUse` Guard Hook

After installing the skill bundle, you can optionally wire the offline `PreToolUse` hook into Claude Code (`~/.claude/settings.json`):

```bash
node ~/.claude/skills/aipwn-guard/scripts/aipwn-guard.mjs install --claude-code
```

To remove the hook cleanly without touching your other hooks:

```bash
node ~/.claude/skills/aipwn-guard/scripts/aipwn-guard.mjs uninstall --claude-code
```

> **Boundary Reminder:** A `PreToolUse` hook provides fast deterministic pre-checks (`allow` / `review` / `block`), but hooks can be bypassed and never replace OS/container sandboxing.
