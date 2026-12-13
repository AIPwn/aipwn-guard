# Skill, Plugin & Extension Security Checklist (Workflow 03)

Evaluate every third-party Agent Skill, Claude/Cursor Plugin, Slash Command, and Hook against these 10 dimensions before installing or trusting it:

| # | Check | Key Question |
| --- | --- | --- |
| 1 | **Origin** | Is the source repository/domain authentic and version-pinned? |
| 2 | **Publisher** | Is the maintainer verifiable and consistent with the package namespace? |
| 3 | **Permissions** | Does it request broad wildcards (`Bash(*)`, `danger-full-access`, `--yolo`)? |
| 4 | **Scripts** | Do bundled `.sh` / `.mjs` / `.py` scripts run obfuscated commands or download remote code? |
| 5 | **Network** | Does it contact external hosts, webhooks, or cloud metadata endpoints? |
| 6 | **Secrets** | Does it read `.env`, `printenv`, `~/.ssh`, `~/.aws`, or token headers? |
| 7 | **Persistence** | Does it edit `.mcp.json`, `.claude/settings.json`, shell profiles, or git hooks? |
| 8 | **Hooks** | Does it register automatic lifecycle hooks (`PreToolUse`, `PostToolUse`, `folderOpen`)? |
| 9 | **Dependencies** | Does it pull unpinned `npx`/`curl \| sh`/floating packages at runtime? |
| 10 | **Updates** | Are updates checksum-verified (`SHA256SUMS` / pinned tags) rather than unverified remote fetches? |

## Evidence & Confidence Discipline

Static patterns indicate risk signals—not proof of malicious intent. Always present exact file paths, line numbers, redacted evidence, and confidence (`high` / `medium` / `low`) rather than branding every third-party Skill malicious.
