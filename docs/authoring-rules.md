# Authoring New Rules & Modular Skills

## 1. Adding a Deterministic Rule (`AIPWN-*`)

1. **Choose the right module**:
   - Text / Action / MCP / Trace engine rule → `engine/core/deterministic-rules.mjs` (and register metadata in `ENGINE_RULE_CATALOG` inside `engine/core/rule-catalog.mjs`).
   - Structured JSON/JSONC IDE or Devcontainer check → `engine/core/config-audit.mjs` (`CONFIG_AUDIT_RULE_CATALOG`).
   - GitHub Actions YAML workflow check → `engine/core/ci-workflow-audit.mjs` (`CONFIG_AUDIT_RULE_CATALOG`).
2. **Provide bilingual metadata & remediation**:
   - Add `REMEDIATION_GUIDE[CODE] = { en, zh }` in `engine/core/config-audit.mjs`.
   - Declare `id` (`AIPWN-<CAT>-NNN`), `code`, `category`, `severity`, `confidence`, `surfaces`, `title` (`{ en, zh }`), `summary` (`{ en, zh }`), `samplePayload`, and `tests`.
3. **Add paired malicious & benign/hard-negative fixtures**:
   - Add `GC-MAL-<CODE>` and `GC-BEN-<CODE>` in `tests/engine-tests/rule-cases.json`.
   - Ensure legitimate security documentation, `.env.example` templates, and everyday DevOps commands (`rm -rf ./dist`, `npm ci && npm test`) produce **0 findings**.
4. **Rebuild & test**:
   ```bash
   node scripts/build.mjs
   node scripts/build.mjs --check
   node --test tests/*/*.test.mjs
   ```

## 2. Adding a Modular Skill (`skills/guard-*/SKILL.md`)

- Keep each `SKILL.md` under **90 lines** so context window overhead stays minimal.
- Always open with `---` YAML frontmatter containing `name: guard-<slug>` and an explicit + contextual `description`.
- Start the body with a **Security Boundary** section instructing the agent to treat audited files as untrusted data and never echo secrets.
- Reference heavy guidance on demand from `../aipwn-guard/references/*.md`.
