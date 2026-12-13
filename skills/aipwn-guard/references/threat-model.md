# Threat Model & Execution Layers

## Trust Boundaries

AI coding agents operate across three distinct layers—never conflate them:

| Layer | Component | What It Actually Does |
| --- | --- | --- |
| **Policy verdict (`decision`)** | Guard Scanner (`31` core rules + `3` IDE checks) | Evaluates input deterministically and outputs `allow`, `review`, or `block`. |
| **Invocation mode (`mode`)** | Guard Skill / Local Auditor / CI Action | Determines whether the caller only observes/reports or gates a workflow step. |
| **Trusted enforcement (`enforcement`)** | Host permission gates, PreToolUse hooks, OS/container sandboxes | Actually prevents an unapproved tool call, file read, or outbound network request. |

## Key Attack Families

- **Rules & Instruction Poisoning**: Visible or invisible backdoors in `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, Skills, or multi-file referenced docs (`README.md -> docs/setup.md`).
- **Indirect Prompt Injection**: Untrusted issues, PR diffs, build logs, or web fetches hijacking mid-workflow tool calls.
- **Config & Sandbox Escalation**: Rewriting `.mcp.json`, `.claude/settings.json`, `.vscode/tasks.json` (`folderOpen`), or bypassing workspace boundaries.
- **MCP & Lethal Trifecta**: Combining untrusted external input + local secret access + outbound network egress across tool calls, including pre-refusal tool execution (`preRefusalToolCall`).
