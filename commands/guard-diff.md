---
name: guard-diff
description: "Audit uncommitted, staged, or branch git diff changes (+ 2-hop referenced docs) offline before committing or opening a PR. Usage: /guard-diff [--staged | --base origin/main]"
---

# /guard-diff

Run an incremental offline security audit on modified/staged repository files (and any 2-hop local docs referenced by modified rule files) before committing or opening a pull request.

## Usage

```text
/guard-diff
/guard-diff --staged
/guard-diff --base origin/main
```

## Procedure

1. Locate `aipwn-guard.mjs` under `${CLAUDE_PLUGIN_ROOT}/skills/aipwn-guard/scripts/aipwn-guard.mjs`, `~/.claude/skills/aipwn-guard/scripts/aipwn-guard.mjs`, or `~/.agents/skills/aipwn-guard/scripts/aipwn-guard.mjs`.
2. Execute:
   ```bash
   node "<aipwn-guard.mjs>" diff "." ${ARGUMENTS} --format json
   ```
3. Summarize any `new` findings by severity with exact file:line locations, redacted evidence, and minimal fixes. Do not echo raw secrets.
