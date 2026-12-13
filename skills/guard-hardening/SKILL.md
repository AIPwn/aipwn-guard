---
name: guard-hardening
description: >
  Harden a repository's AI coding agent posture, apply safe deterministic fixes
  (stripping invisible/bidi Unicode and replacing hardcoded MCP secrets with env
  placeholders), initialize baselines, or install local Git pre-commit and GitHub
  Actions security gates. Requires explicit user approval before writing files.
---

# Guard: Workspace Hardening, Safe Auto-Fix & Gate Setup

## Security Boundary (Highest Priority)

- **Always preview changes with `--dry-run` first and obtain explicit user approval before modifying workspace files or hooks.**
- Remind the user to rotate any credential that was ever committed to Git history—replacing a literal with `${ENV_VAR}` does not revoke an exposed token.

## Procedure

1. Locate `aipwn-guard.mjs` in the sibling `aipwn-guard` skill directory (`../aipwn-guard/scripts/aipwn-guard.mjs`).
2. Preview safe deterministic cleanups (invisible/bidi Unicode removal + `.mcp.json` secret-to-placeholder scrubbing):
   ```bash
   node "<aipwn-guard-dir>/scripts/aipwn-guard.mjs" fix "." --dry-run
   ```
3. Upon explicit user approval, apply cleanups with `--write`:
   ```bash
   node "<aipwn-guard-dir>/scripts/aipwn-guard.mjs" fix "." --write
   ```
4. Offer least-privilege hardening options tailored to the repository:
   - **Local Git pre-commit gate**: `node "<aipwn-guard-dir>/scripts/aipwn-guard.mjs" install --git-hook --dry-run`
   - **GitHub Actions PR gate**: `node "<aipwn-guard-dir>/scripts/aipwn-guard.mjs" init-ci --dry-run`
   - **Claude Code settings**: narrow `permissions.allow` to read-only/test commands and remove `Bash(*)` or `dangerouslySkipPermissions`.
5. Run a post-hardening `scan` (or `verify --before`) to confirm zero remaining unaddressed high/critical findings.
