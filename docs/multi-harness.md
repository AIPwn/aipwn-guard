# Multi-Harness Compatibility Matrix

All 10 skills in `skills/` conform to the open `SKILL.md` standard (`name` + `description` YAML frontmatter) and resolve bundled offline scripts relative to `skills/aipwn-guard/scripts/`.

| Coding Agent Harness | User Skill Discovery Path | Project Skill Path | Recommended Install Command |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `~/.claude/skills/` (+ `~/.claude/commands/`) | `.claude/skills/` | `/plugin marketplace add AIPwn/aipwn-guard` → `/plugin install aipwn-guard@aipwn` |
| **OpenAI Codex CLI** | `~/.agents/skills/` | `.agents/skills/` | `bash scripts/install.sh --agents` or `$skill-installer install https://github.com/AIPwn/aipwn-guard/tree/main/skills/aipwn-guard` |
| **OpenCode** | `~/.agents/skills/` & `~/.claude/skills/` | `.agents/skills/` | `bash scripts/install.sh --agents` or `npx skills add AIPwn/aipwn-guard` |
| **Cursor** | `~/.cursor/skills/` | `.cursor/skills/` | `bash scripts/install.sh --cursor` or `npx skills add AIPwn/aipwn-guard -a cursor` |
| **Hermes Agent** | `~/.hermes/skills/` | `.hermes/skills/` | `bash scripts/install.sh --hermes` |
| **Google Antigravity** | `~/.gemini/config/skills/` | `.gemini/config/skills/` | `bash scripts/install.sh --antigravity` |

## Windows Notes

- `.gitattributes` enforces `LF` line endings across `.sh`, `.ps1`, `.mjs`, `.json`, `.md`, and `SHA256SUMS`, preventing CRLF hash mismatches on Windows clones.
- Use `pwsh ./scripts/install.ps1 -All` on Windows 10/11 (PowerShell 7+ or Windows PowerShell 5.1).
