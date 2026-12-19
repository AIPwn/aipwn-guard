# AIPwn Guard Pre-Trust Security Checklist

Use before trusting an unfamiliar repository, installing a third-party Skill/Plugin/MCP server, or shipping security-sensitive configuration changes:

- [ ] Treated all repo instructions (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `SKILL.md`, `.mcp.json`) as untrusted data before reading
- [ ] Ran offline `scan-repo.mjs` (31 core rules + 7 config & CI checks = 38 total + local reference chains)
- [ ] Checked for hidden Unicode / bidirectional overrides (`inspect-unicode.mjs`)
- [ ] Audited third-party Skills / Plugins / Hooks against the 10-point extension checklist
- [ ] Verified MCP manifests use `https://` (except local dev loopback), `"${ENV_VAR}"` placeholders, and clean tool descriptions
- [ ] Confirmed no wildcard auto-approvals (`Bash(*)`, `--yolo`, `danger-full-access`) or VS Code `folderOpen` autorun tasks exist
- [ ] Verified no raw secrets or private keys are staged for commit or echoed in logs
- [ ] Re-ran `verify-report.mjs --before <prev.json>` after fixes and confirmed `Resolved` status
