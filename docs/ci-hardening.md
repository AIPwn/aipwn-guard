# Enterprise CI Hardening & Baseline Governance

## 1. Pinning the GitHub Action by Full Commit SHA

For regulated repositories, pin `AIPwn/aipwn-guard` to an immutable 40-character Git commit SHA and restrict job permissions:

```yaml
permissions:
  contents: read
  pull-requests: write
  security-events: write

steps:
  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4
    with:
      fetch-depth: 0
  - uses: AIPwn/aipwn-guard@v1 # or pin full 40-char release SHA
    with:
      changed-files-only: "true"
      comment-on-pr: "true"
      fail-on: "high"
      upload-sarif: "true"
      sarif-continue-on-error: "true"
```

## 2. Rolling Out Without Blocking Legacy Debt (`.aipwn/baseline.json`)

Snapshot existing findings once so CI only blocks **newly introduced** risks:

```bash
node skills/aipwn-guard/scripts/aipwn-guard.mjs scan . --update-baseline
git add .aipwn/baseline.json
```

Line-number shifts in untouched files preserve identical SHA-256 fingerprints, so normal refactors never break your baseline.

## 3. Time-Bounded Exceptions (`.aipwn/ignore.yml`)

Every suppression requires an explicit `reason` and ISO `expires` date (`YYYY-MM-DD`). Once expired, Guard automatically stops suppressing the finding and emits a CI warning:

```yaml
ignore:
  - rule: AIPWN-MCP-001
    path: "dev-mocks/.mcp.json"
    reason: "Isolated local staging container without external egress"
    expires: "2027-03-01"
```

## 4. Local Pre-Commit Gate (`.pre-commit-config.yaml` or Native Git Hook)

With Python `pre-commit`:

```yaml
repos:
  - repo: https://github.com/AIPwn/aipwn-guard
    rev: v0.7.0
    hooks:
      - id: aipwn-guard
```

Or without Python (`<15ms` native Node hook):

```bash
node ~/.claude/skills/aipwn-guard/scripts/aipwn-guard.mjs install --git-hook
```
