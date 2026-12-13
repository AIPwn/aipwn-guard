# Remediation & Verification Protocol (Workflow 08)

## Never Claim "Fixed" Without Re-Verification

Follow this 5-step verification loop whenever remediating findings:

1. **Snapshot before**: Save the pre-fix scan JSON:
   ```bash
   node "<SKILL_DIR>/scripts/scan-repo.mjs" "." --format json --output /tmp/aipwn-before.json
   ```
2. **Review & request approval**: Present minimal, targeted edits (never silently disable rules or widen ignore globs).
3. **Apply minimal patch**: Strip malicious directives/invisible Unicode, replace hardcoded tokens with `"${ENV_VAR}"` placeholders, switch remote MCP endpoints to `https://`, narrow wildcard permissions, remove `folderOpen` autorun tasks.
4. **Verify after**: Run the verification engine to compare fingerprints before vs. after:
   ```bash
   node "<SKILL_DIR>/scripts/verify-report.mjs" --before /tmp/aipwn-before.json "." --format markdown
   ```
5. **Report exact verification status**:
   - **`Resolved`**: Every prior active finding disappeared and 0 new findings were introduced.
   - **`Partially Resolved`**: At least one prior finding resolved, but others remain or new findings appeared.
   - **`Still Detected`**: Zero prior findings resolved.
   - **`Not Verifiable`**: Missing/malformed baseline report, 0 prior findings, or 0 files scanned.
   - Always list remaining unverified semantic or runtime risks honestly.
