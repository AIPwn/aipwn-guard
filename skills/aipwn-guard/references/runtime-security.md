# Runtime Security & PreToolUse Hooks (Workflow 05)

## How Guard Hook Works

`aipwn-guard hook --claude-code` evaluates incoming tool-call envelopes offline in under 1 ms before execution, logging redacted audit metadata locally.

## Explicit Security Boundary

- **Skill instructions are advisory**: Text inside `SKILL.md` guides the model's reasoning and workflow, but cannot enforce hard blocks if the model is compromised by a novel semantic injection.
- **PreToolUse hooks can be bypassed**: Hooks only inspect tool calls routed through the host hook adapter. Out-of-band scripts, unhooked tools, argument obfuscation, or host runtime changes can bypass hooks. **PreToolUse hooks do not constitute an OS-level security boundary.**
- **Production defense-in-depth**: Always combine Guard Skill + Guard Hook with OS/container sandboxing (non-root user, read-only rootfs, network egress allowlist) and least-privilege scoped credentials.
