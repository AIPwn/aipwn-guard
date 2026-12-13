# Architecture & Security Boundary (`decision ≠ enforcement`)

`AIPwn/aipwn-guard` is architected around four decoupled layers with zero third-party runtime dependencies:

1. **`engine/core/` (Pure Browser- & Node-Safe ESM)**
   - Zero `node:*` imports. Runs identically in Node.js 20+ and inside browser memory (`https://aipwn.org/auditor`).
   - Includes `deterministic-rules.mjs` (31 core rules + Base64/Hex/URL pre-decoding), `config-audit.mjs` & `ci-workflow-audit.mjs` (7 structured IDE/Devcontainer/CI checks), `parsers/jsonc.mjs`, `fixer.mjs`, `discovery.mjs`, `policy.mjs`, `scan.mjs` (with 2-hop local doc reference-chain traversal), `verify.mjs`, and `report/{json,sarif,markdown,html}.mjs`.
2. **`engine/cli/` & `engine/action/` (Node.js 20+ Adapters)**
   - Wraps `engine/core/` with filesystem discovery, `git diff` integration (`git-diff.mjs`), personal coding-agent environment auditing (`env-auditor.mjs`), `PreToolUse` hook adapters (`adapters.mjs`), `.git/hooks/pre-commit` installation (`installer.mjs`), and GitHub Actions SARIF/PR-comment integration (`engine/action/index.mjs`).
3. **`scripts/build.mjs` (Reproducible Single-File Bundler)**
   - Compiles `engine/` into `skills/aipwn-guard/scripts/aipwn-guard.mjs` and `dist/index.mjs`, exports `skills/aipwn-guard/rules/*.json`, and stamps `manifest.json` + `SHA256SUMS`.
   - Enforced in CI via `node scripts/build.mjs --check` across Linux, macOS, and Windows.
4. **`skills/` & `commands/` (Agent-Native Copilot Surface)**
   - 10 concise `<90`-line `SKILL.md` modules that auto-load on demand across Claude Code, Codex, OpenCode, Cursor, Hermes, and Antigravity, loading deep topic guides from `skills/aipwn-guard/references/*.md` progressively.

## Three Distinct Concepts: `decision`, `mode`, and `enforcement`

- **`decision` (`allow` | `review` | `block`)**: An advisory deterministic verdict computed from static patterns and capability schemas.
- **`mode`**: How the caller invokes Guard (`skill`, `cli`, `pre-commit`, `github-action`, or `PreToolUse` hook).
- **`enforcement`**: Actual prevention of unsafe execution—which belongs to **host permission gates and OS/container sandboxes** (e.g. Docker/VM isolation, read-only mounts, network egress allowlists, scoped ephemeral credentials). Never treat a static scanner or prompt-level Skill as a substitute for an OS sandbox.
