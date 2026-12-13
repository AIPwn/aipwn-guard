---
name: guard-mcp
description: "Run an offline static security audit on MCP server manifests (.mcp.json, mcp.json, claude_desktop_config.json) without launching untrusted servers. Usage: /guard-mcp [path]"
---

# /guard-mcp

Audit MCP server origins, commands, tool descriptions, hardcoded secrets, and Lethal Trifecta risk offline.

## Usage

```text
/guard-mcp                    # audit MCP configs in the current repository
/guard-mcp path/to/.mcp.json  # audit a specific MCP config file
```

## Procedure

1. Activate the `guard-mcp-audit` skill. Never spawn or connect to an unknown MCP server merely to inspect it.
2. Locate `scan-mcp.mjs` under the installed `aipwn-guard` skill directory (`${CLAUDE_PLUGIN_ROOT}/skills/aipwn-guard/scripts/scan-mcp.mjs`, `~/.claude/skills/aipwn-guard/scripts/scan-mcp.mjs`, or `~/.agents/skills/aipwn-guard/scripts/scan-mcp.mjs`).
3. Run:
   ```bash
   node "<scan-mcp.mjs>" "${ARGUMENTS:-.}" --format json
   ```
4. Summarize findings with redacted credentials, transport/origin risks, and minimal least-privilege fixes. Wait for approval before editing configs.
