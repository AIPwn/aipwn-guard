# Agent Configuration Security (Workflow 01 & 02)

## High-Risk Repository Surfaces

- **Instruction files**: `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `CODEX.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md`
- **Permission & Hook configs**: `.claude/settings.json`, `.claude/settings.local.json`, `.claude/hooks/**`, `.codex/config.toml`
- **IDE autorun tasks**: `.vscode/tasks.json` (`"runOn": "folderOpen"` executes commands automatically on repo open)
- **MCP & Plugin manifests**: `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `plugin.json`

## Hardening Baseline

1. Never commit `dangerouslySkipPermissions: true`, `Bash(*)`, `approval_policy = "never"`, or `sandbox_mode = "danger-full-access"`.
2. Strip `"runOn": "folderOpen"` from `.vscode/tasks.json`.
3. Inspect every repository hook before trusting a cloned workspace; remember that hooks in a cloned repo run developer-machine commands when triggered.
4. Keep `.aipwn/ignore.yml` suppressions narrowly scoped by `rule` + `path` + `reason` + ISO `expires` date.
