/**
 * @aipwn/guard-core — Browser- and Node-compatible zero-dependency AI Agent
 * security engine (MIT).
 *
 * All exports from this root entrypoint remain strictly browser-safe (zero
 * `node:*` imports). Filesystem discovery helpers live in `discovery.mjs`
 * with injectable I/O so Web playgrounds, CLI, and GitHub Actions share the
 * exact same deterministic rules, redaction, policy, and report formatters.
 */

export * from "./constants.mjs";
export * from "./errors.mjs";
export * from "./normalize.mjs";
export * from "./deterministic-rules.mjs";
export * from "./policy-engine.mjs";
export * from "./schemas.mjs";
export * from "./parsers/jsonc.mjs";
export * from "./ci-workflow-audit.mjs";
export * from "./fixer.mjs";
export * from "./config-audit.mjs";
export * from "./rule-catalog.mjs";
export * from "./hash.mjs";
export * from "./discovery.mjs";
export * from "./policy.mjs";
export * from "./scan.mjs";
export * from "./verify.mjs";
export * from "./report/json.mjs";
export * from "./report/sarif.mjs";
export * from "./report/markdown.mjs";
export * from "./report/html.mjs";
