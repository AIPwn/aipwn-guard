# Contributing to AIPwn Guard

Thank you for helping improve **AIPwn Guard** (`https://github.com/AIPwn/aipwn-guard`)!

## Core Engineering Rules

1. **Zero runtime dependencies**: `engine/core/*`, `engine/cli/*`, and `engine/action/*` must use pure ECMAScript modules (`node:*` builtins only in `engine/cli` and `engine/action`; **zero `node:*` imports in `engine/core`** so the exact same engine runs inside browser memory on `aipwn.org/auditor`).
2. **Never publish to npm**: `package.json` stays `"private": true`. Distribution happens strictly through GitHub (`skills/`, `.claude-plugin/`, `scripts/install.sh`, `scripts/install.ps1`, `.pre-commit-hooks.yaml`, and `uses: AIPwn/aipwn-guard@v1`).
3. **Low false-positive discipline**: Every new or modified `AIPWN-*` rule must include paired malicious positive fixtures and benign / hard-negative fixtures (such as legitimate security docs or DevOps commands) in `tests/engine-tests/rule-cases.json`, keeping Benign FPR ≤ 1.0% (currently `0.0%`).
4. **Zero secret echoing**: Never print or log matched credential literals, private keys, or raw tool arguments in findings, SARIF outputs, PR comments, or JSONL logs.
5. **Reproducible bundles**: Whenever you edit `engine/`, `skills/aipwn-guard/`, or rules, run `node scripts/build.mjs` so compiled bundles (`skills/aipwn-guard/scripts/aipwn-guard.mjs` and `dist/index.mjs`), rule exports, `manifest.json`, and `SHA256SUMS` match `node scripts/build.mjs --check` byte-for-byte.

## Development Workflow

```bash
# 1. Rebuild CLI bundle, GitHub Action dist, rule JSONs, manifest.json & SHA256SUMS
node scripts/build.mjs

# 2. Verify zero drift across generated deliverables
node scripts/build.mjs --check

# 3. Run the full test suite (Node 20+)
node --test tests/*/*.test.mjs
```

See [docs/authoring-rules.md](docs/authoring-rules.md) for a step-by-step guide to adding a new `AIPWN-*` rule or modular Skill.
