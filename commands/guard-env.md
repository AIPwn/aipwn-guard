---
name: guard-env
description: "Run an offline read-only security audit of your local AI coding-agent environment (~/.claude, ~/.codex, ~/.agents/skills, ~/.cursor, Claude Desktop, Windsurf). Usage: /guard-env"
---

# /guard-env

Inspect your personal installed AI coding-agent configurations offline with zero uploads.

## Usage

```text
/guard-env
```

## Procedure

1. Activate the `guard-env-audit` skill. Keep execution strictly read-only and offline.
2. Locate `scan-env.mjs` under the installed `aipwn-guard` skill directory (`${CLAUDE_PLUGIN_ROOT}/skills/aipwn-guard/scripts/scan-env.mjs`, `~/.claude/skills/aipwn-guard/scripts/scan-env.mjs`, or `~/.agents/skills/aipwn-guard/scripts/scan-env.mjs`).
3. Run:
   ```bash
   node "<scan-env.mjs>" --json
   ```
4. Report wildcard permissions (`Bash(*)`), exposed tokens (always redacted), insecure remote MCP origins, and suspicious hooks, with actionable hardening recommendations.
