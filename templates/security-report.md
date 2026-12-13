# AIPwn Guard Security Report

- **Target**: `<repository-or-path>`
- **Guard Skill Version**: `0.3.0` (`det-rules-2026-12-13.1`)
- **Mode**: Local offline audit (zero uploads, secrets redacted)
- **Overall Status**: `Needs Review` | `Action Required` | `Pass (Static Checks Only)`

## Summary

| Critical | High | Medium | Low | Info | Files Scanned |
| --- | --- | --- | --- | --- | --- |
| 0 | 0 | 0 | 0 | 0 | 0 |

## Findings

| Severity | Confidence | Rule ID | Location | Redacted Evidence | Recommended Fix |
| --- | --- | --- | --- | --- | --- |
| `HIGH` | `high` | `AIPWN-...` | `path:line` | `<redacted snippet>` | `<minimal patch>` |

## Verification Status (Post-Fix)

- **Status**: `Resolved` | `Partially Resolved` | `Still Detected` | `Not Verifiable`
- **Before → After**: `<N> → <M>` active findings (`<K>` resolved, `<J>` newly introduced)

## Remaining Limitations

Static deterministic checks (`31` core rules + `3` IDE checks) detect known signatures, invisible Unicode, multi-file link chains, and structural config hazards. They cannot prove the absence of semantic prompt injection or runtime exploitation; pair with OS/container sandboxing and least-privilege permissions.
