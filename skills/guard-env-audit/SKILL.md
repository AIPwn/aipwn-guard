---
name: guard-env-audit
description: >
  Audit the developer's local AI coding-agent environment offline (read-only,
  zero upload). Auto-loads when asked to inspect personal Claude Code, Claude
  Desktop, OpenAI Codex, Cursor, or Windsurf settings, MCP configs, hooks, or
  installed skills for wildcard permissions, credential exposure, or backdoors.
---

# Guard: Local Coding-Agent Environment Audit

## Security Boundary (Highest Priority)

- **Strictly read-only and offline.** Never upload local configuration files, paths, or credentials to any remote endpoint.
- Raw secrets found in personal configs MUST remain redacted in all explanations and reports.
- Automatically skips `examples/`, `tests/`, and `fixtures/` inside installed security skills so benign test fixtures do not cause false alarms.

## Procedure

1. Locate the bundled environment auditor (`../aipwn-guard/scripts/scan-env.mjs`, or `~/.claude/skills/aipwn-guard/scripts/scan-env.mjs` / `~/.agents/skills/aipwn-guard/scripts/scan-env.mjs`). Confirm it exists locally.
2. Run the read-only offline audit:
   ```bash
   node "<aipwn-guard-dir>/scripts/scan-env.mjs" --json
   ```
   Covers `~/.claude.json`, `~/.claude/settings.json`, `~/.claude/hooks/*`, `~/.claude/skills/*`, Claude Desktop config, `~/.codex/*`, `~/.agents/skills/*`, `~/.cursor/*`, and Windsurf configs.
3. Read `../aipwn-guard/references/secrets-and-permissions.md` and `../aipwn-guard/references/runtime-security.md` on demand when reviewing findings.
4. Highlight any wildcard `Bash(*)` allowlists, unpinned remote MCP servers, hardcoded API tokens, or suspicious hook commands, and propose minimal least-privilege hardening steps (applying changes only after explicit user approval).
