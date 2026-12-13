---
name: guard-verify
description: "Re-scan after remediation and grade before vs. after fingerprints (Resolved / Partially Resolved / Still Detected). Usage: /guard-verify --before <before.json> [path]"
---

# /guard-verify

Verify that authorized security fixes genuinely eliminated the targeted findings without introducing regressions.

## Usage

```text
/guard-verify --before /tmp/aipwn-before.json .
```

## Procedure

1. Activate the `guard-fix-verify` skill.
2. Locate `verify-report.mjs` under the installed `aipwn-guard` skill directory (`${CLAUDE_PLUGIN_ROOT}/skills/aipwn-guard/scripts/verify-report.mjs`, `~/.claude/skills/aipwn-guard/scripts/verify-report.mjs`, or `~/.agents/skills/aipwn-guard/scripts/verify-report.mjs`).
3. Run:
   ```bash
   node "<verify-report.mjs>" ${ARGUMENTS} --format json
   ```
4. Present the exact verification status (`Resolved`, `Partially Resolved`, `Still Detected`, or `Not Verifiable`) and offer `aipwn-guard init-ci` if the user wants continuous PR gating.
