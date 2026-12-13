# AIPwn Guard GitHub Action (`actions/guard-action`)

Zero-dependency Node 20 offline security scanner for AI coding agent configs (`CLAUDE.md`, `AGENTS.md`, `.cursor/rules/*`, `.codex/*`), MCP manifests (`.mcp.json`, `.vscode/mcp.json`), `.vscode/tasks.json`, skills, hooks, and plugin manifests.

- **Zero uploads by default**: runs completely offline in the GitHub Actions runner; raw secrets are always redacted.
- **Zero runtime `npm install`**: ships a pre-bundled `dist/index.mjs`.
- **PR-friendly baseline diffing**: auto-loads `.aipwn/baseline.json` and expiring `.aipwn/ignore.yml` so PRs only fail on **new** risks.
- **SARIF 2.1.0 + PR Step Summary**: uploads alerts to GitHub Security and writes the Top 5 new findings to `$GITHUB_STEP_SUMMARY`.

## Usage

```yaml
name: AIPwn Security

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: AIPwn/guard-action@v1
        with:
          path: "."
          fail-on: "high"
          format: "sarif"
          upload-sarif: "true"
```
