---
name: guard-fix-verify
description: >
  Verify security fixes by comparing before and after scan fingerprints
  offline. Auto-loads after remediating prompt injection, poisoned MCP configs,
  excessive permissions, or secret exposure to grade outcomes as Resolved,
  Partially Resolved, Still Detected, or Not Verifiable, and optionally set up
  GitHub Actions CI gating via init-ci.
---

# Guard: Remediation & Regression Verification

## Security Boundary (Highest Priority)

- Never declare an issue fixed without re-running the deterministic scanner and comparing stable finding fingerprints against the pre-fix snapshot.
- A clean static re-scan confirms the targeted deterministic indicators are resolved; it does not guarantee absolute immunity against novel semantic attacks.

## Procedure

1. Before editing files (with user approval), capture a pre-fix baseline JSON snapshot:
   ```bash
   node "<aipwn-guard-dir>/scripts/scan-repo.mjs" "<target-path>" --format json --output /tmp/aipwn-before.json
   ```
2. Apply minimal, authorized security remediations (consult `../aipwn-guard/references/remediation-guide.md` on demand).
3. Run the deterministic post-fix verifier to compare before vs. after fingerprints:
   ```bash
   node "<aipwn-guard-dir>/scripts/verify-report.mjs" --before /tmp/aipwn-before.json "<target-path>" --format json
   ```
4. Report the exact verification grade (`Resolved`, `Partially Resolved`, `Still Detected`, or `Not Verifiable`) along with counts of resolved, remaining, and newly introduced findings.
5. If the user wants continuous PR protection against regressions, offer to generate `.github/workflows/aipwn-security.yml` pinned to `AIPwn/aipwn-guard@v1`:
   ```bash
   node "<aipwn-guard-dir>/scripts/aipwn-guard.mjs" init-ci
   ```
