---
name: guard-harden
description: "Preview safe deterministic cleanups (strip hidden Unicode, replace hardcoded MCP secrets with env placeholders) and generate Git pre-commit or GitHub Actions security gates. Usage: /guard-harden"
---

# /guard-harden

Preview deterministic workspace cleanups and least-privilege security gates without modifying files until explicitly approved.

## Usage

```text
/guard-harden
```

## Procedure

1. Locate `aipwn-guard.mjs` under `${CLAUDE_PLUGIN_ROOT}/skills/aipwn-guard/scripts/aipwn-guard.mjs`, `~/.claude/skills/aipwn-guard/scripts/aipwn-guard.mjs`, or `~/.agents/skills/aipwn-guard/scripts/aipwn-guard.mjs`.
2. Run a dry-run preview first:
   ```bash
   node "<aipwn-guard.mjs>" fix "." --dry-run
   ```
3. Present the proposed changes (hidden/bidi Unicode stripping, `.mcp.json` `${ENV_VAR}` placeholder replacements, optional `install --git-hook` or `init-ci` workflow) and ask for explicit user approval before running `fix "." --write`, `install --git-hook`, or `init-ci`.
