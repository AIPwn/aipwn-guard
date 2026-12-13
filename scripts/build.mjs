#!/usr/bin/env node

/**
 * Canonical zero-dependency reproducible builder for `AIPwn/aipwn-guard`:
 *
 * 1. Bundles `engine/core/*` + `engine/cli/*` -> `skills/aipwn-guard/scripts/aipwn-guard.mjs`
 * 2. Bundles `engine/core/*` + `engine/cli/{adapters,workspace-scanner}` + `engine/action/index.mjs` -> `dist/index.mjs`
 * 3. Exports machine-readable rules JSON into `skills/aipwn-guard/rules/*.json`
 * 4. Computes `skills/aipwn-guard/manifest.json` and `skills/aipwn-guard/SHA256SUMS`
 *
 * Pass `--check` in CI/tests across Linux, macOS, and Windows to verify 100%
 * byte-identical reproducibility with zero drift between `engine/` source and
 * committed deliverables.
 */

import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { DETERMINISTIC_RULE_COUNT, RULES_VERSION } from "../engine/core/deterministic-rules.mjs";
import { CONFIG_CHECK_COUNT, getFullRuleCatalog, TOTAL_CHECK_COUNT } from "../engine/core/rule-catalog.mjs";
import { GUARD_CORE_VERSION } from "../engine/core/scan.mjs";
import { GUARD_VERSION } from "../engine/cli/adapters.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, "..");
const SKILL_ROOT = join(REPO_ROOT, "skills", "aipwn-guard");
const CLI_BUNDLE_OUT = join(SKILL_ROOT, "scripts", "aipwn-guard.mjs");
const ACTION_BUNDLE_OUT = join(REPO_ROOT, "dist", "index.mjs");

const CORE_MODULES = [
  { id: "constants", file: join(REPO_ROOT, "engine/core/constants.mjs") },
  { id: "normalize", file: join(REPO_ROOT, "engine/core/normalize.mjs") },
  { id: "jsonc", file: join(REPO_ROOT, "engine/core/parsers/jsonc.mjs") },
  { id: "deterministic-rules", file: join(REPO_ROOT, "engine/core/deterministic-rules.mjs") },
  { id: "policy-engine", file: join(REPO_ROOT, "engine/core/policy-engine.mjs") },
  { id: "ci-workflow-audit", file: join(REPO_ROOT, "engine/core/ci-workflow-audit.mjs") },
  { id: "fixer", file: join(REPO_ROOT, "engine/core/fixer.mjs") },
  { id: "config-audit", file: join(REPO_ROOT, "engine/core/config-audit.mjs") },
  { id: "rule-catalog", file: join(REPO_ROOT, "engine/core/rule-catalog.mjs") },
  { id: "hash", file: join(REPO_ROOT, "engine/core/hash.mjs") },
  { id: "discovery", file: join(REPO_ROOT, "engine/core/discovery.mjs") },
  { id: "policy", file: join(REPO_ROOT, "engine/core/policy.mjs") },
  { id: "scan", file: join(REPO_ROOT, "engine/core/scan.mjs") },
  { id: "verify", file: join(REPO_ROOT, "engine/core/verify.mjs") },
  { id: "json", file: join(REPO_ROOT, "engine/core/report/json.mjs") },
  { id: "sarif", file: join(REPO_ROOT, "engine/core/report/sarif.mjs") },
  { id: "markdown", file: join(REPO_ROOT, "engine/core/report/markdown.mjs") },
  { id: "html", file: join(REPO_ROOT, "engine/core/report/html.mjs") }
];

const CLI_MODULES = [
  ...CORE_MODULES,
  { id: "adapters", file: join(REPO_ROOT, "engine/cli/adapters.mjs") },
  { id: "engine", file: join(REPO_ROOT, "engine/cli/engine.mjs") },
  { id: "installer", file: join(REPO_ROOT, "engine/cli/installer.mjs") },
  { id: "mcp-scanner", file: join(REPO_ROOT, "engine/cli/mcp-scanner.mjs") },
  { id: "repo-scanner", file: join(REPO_ROOT, "engine/cli/repo-scanner.mjs") },
  { id: "workspace-scanner", file: join(REPO_ROOT, "engine/cli/workspace-scanner.mjs") },
  { id: "env-auditor", file: join(REPO_ROOT, "engine/cli/env-auditor.mjs") },
  { id: "git-diff", file: join(REPO_ROOT, "engine/cli/git-diff.mjs") },
  { id: "cli", file: join(REPO_ROOT, "engine/cli/cli.mjs") }
];

const ACTION_MODULES = [
  ...CORE_MODULES,
  { id: "adapters", file: join(REPO_ROOT, "engine/cli/adapters.mjs") },
  { id: "workspace-scanner", file: join(REPO_ROOT, "engine/cli/workspace-scanner.mjs") },
  { id: "action", file: join(REPO_ROOT, "engine/action/index.mjs") }
];

function normalizeLf(str) {
  return String(str).replace(/\r\n/g, "\n");
}

function specifierToModuleId(specifier) {
  if (specifier.startsWith("node:")) return specifier;
  return basename(specifier, extname(specifier));
}

function formatDestructureList(raw) {
  return raw
    .split(",")
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => part.replace(/\s+as\s+/g, ": "))
    .join(", ");
}

function transformModule(mod, nodeBuiltins) {
  let code = normalizeLf(readFileSync(mod.file, "utf8"));
  const exportedNames = new Set();
  const deferredExportBlocks = [];

  code = code.replace(
    /^import\s+\{([\s\S]*?)\}\s+from\s+["']([^"']+)["'];?/gm,
    (_, bindings, specifier) => {
      const target = specifierToModuleId(specifier);
      if (target.startsWith("node:")) nodeBuiltins.add(target);
      return `const { ${formatDestructureList(bindings)} } = __resolve(${JSON.stringify(target)});`;
    }
  );

  code = code.replace(/^export\s+async\s+function\s+(\w+)\s*\(/gm, (_, name) => {
    exportedNames.add(name);
    return `async function ${name}(`;
  });

  code = code.replace(/^export\s+function\s+(\w+)\s*\(/gm, (_, name) => {
    exportedNames.add(name);
    return `function ${name}(`;
  });

  code = code.replace(/^export\s+class\s+(\w+)\b/gm, (_, name) => {
    exportedNames.add(name);
    return `class ${name}`;
  });

  code = code.replace(/^export\s+(const|let|var)\s+(\w+)\b/gm, (_, kind, name) => {
    exportedNames.add(name);
    return `${kind} ${name}`;
  });

  code = code.replace(/^export\s+\{([^}]+)\};?/gm, (_, rawList) => {
    for (const part of rawList.split(",").map((s) => s.trim()).filter(Boolean)) {
      const [localName, exportedName] = part.split(/\s+as\s+/).map((s) => s.trim());
      deferredExportBlocks.push(`  __exports.${exportedName || localName} = ${localName};`);
    }
    return "";
  });

  const exportLines = [
    ...[...exportedNames].map((name) => `  __exports.${name} = ${name};`),
    ...deferredExportBlocks
  ];

  const indentedBody = code
    .split("\n")
    .map((line) => (line ? `  ${line}` : ""))
    .join("\n");

  return `__modules[${JSON.stringify(mod.id)}] = (() => {
  const __exports = {};
${indentedBody}
${exportLines.join("\n")}
  return __exports;
})();`;
}

export function generateCliBundleSource() {
  const nodeBuiltins = new Set();
  const blocks = CLI_MODULES.map((mod) => transformModule(mod, nodeBuiltins));
  const sortedBuiltins = [...nodeBuiltins].sort();
  const builtinImports = sortedBuiltins
    .map((id) => `import * as __${id.replace(":", "_")} from "${id}";`)
    .join("\n");
  const builtinMap = sortedBuiltins
    .map((id) => `  ${JSON.stringify(id)}: __${id.replace(":", "_")},`)
    .join("\n");

  return `#!/usr/bin/env node
/**
 * AIPwn Guard v${GUARD_VERSION} — Standalone Zero-Dependency Bundle
 * License: MIT (https://github.com/AIPwn/aipwn-guard)
 * Rules Version: ${RULES_VERSION}
 *
 * Generated by scripts/build.mjs from engine/core + engine/cli. Do not edit by hand.
 * Runs ${TOTAL_CHECK_COUNT} deterministic security checks (${DETERMINISTIC_RULE_COUNT} core rules + ${CONFIG_CHECK_COUNT} config/CI checks)
 * 100% locally offline with zero network calls and zero third-party dependencies.
 */

${builtinImports}

const __builtins = {
${builtinMap}
};

const __modules = {};
function __resolve(id) {
  if (__builtins[id]) return __builtins[id];
  if (!__modules[id]) throw new Error(\`Missing internal module: \${id}\`);
  return __modules[id];
}

${blocks.join("\n\n")}

const __exitCode = await __modules.cli.runCli(process.argv.slice(2));
if (__exitCode !== 0) {
  process.exitCode = __exitCode;
}
`;
}

export function generateActionBundleSource() {
  const nodeBuiltins = new Set();
  const blocks = ACTION_MODULES.map((mod) => transformModule(mod, nodeBuiltins));
  const sortedBuiltins = [...nodeBuiltins].sort();
  const builtinImports = sortedBuiltins
    .map((id) => `import * as __${id.replace(":", "_")} from "${id}";`)
    .join("\n");
  const builtinMap = sortedBuiltins
    .map((id) => `  ${JSON.stringify(id)}: __${id.replace(":", "_")},`)
    .join("\n");

  return `#!/usr/bin/env node
/**
 * AIPwn Guard GitHub Action v${GUARD_VERSION} — Pre-Bundled Zero-Dependency Runner
 * License: MIT (https://github.com/AIPwn/aipwn-guard)
 * Generated by scripts/build.mjs from engine/core + engine/cli + engine/action. Do not edit by hand.
 */

${builtinImports}

const __builtins = {
${builtinMap}
};

const __modules = {};
function __resolve(id) {
  if (__builtins[id]) return __builtins[id];
  if (!__modules[id]) throw new Error(\`Missing internal module: \${id}\`);
  return __modules[id];
}

${blocks.join("\n\n")}

const __exitCode = await __modules.action.runGuardAction();
if (__exitCode !== 0) {
  process.exitCode = __exitCode;
}
`;
}

function sha256Buffer(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function buildRuleArtifacts() {
  const fullCatalog = getFullRuleCatalog();
  const coreRules = fullCatalog.filter((r) => r.source === "engine");
  const configChecks = fullCatalog.filter((r) => r.source === "config");

  const catalogJson = `${JSON.stringify(
    {
      schemaVersion: "1.0.0",
      rulesVersion: RULES_VERSION,
      counts: {
        coreDetectionRules: coreRules.length,
        ideConfigChecks: configChecks.length,
        totalChecks: fullCatalog.length
      },
      rules: fullCatalog
    },
    null,
    2
  )}\n`;

  const severityMap = {};
  for (const r of fullCatalog) {
    severityMap[r.id] = {
      legacyCode: r.legacyCode,
      severity: r.severity,
      confidence: r.confidence,
      category: r.category,
      channel: r.channel
    };
  }
  const severityJson = `${JSON.stringify(
    {
      schemaVersion: "1.0.0",
      rulesVersion: RULES_VERSION,
      byRuleId: severityMap
    },
    null,
    2
  )}\n`;

  const byCategory = {};
  for (const r of fullCatalog) {
    byCategory[r.category] = (byCategory[r.category] || 0) + 1;
  }
  const metadataJson = `${JSON.stringify(
    {
      schemaVersion: "1.0.0",
      skillVersion: GUARD_VERSION,
      scannerVersion: GUARD_CORE_VERSION,
      rulesVersion: RULES_VERSION,
      coreDetectionRules: DETERMINISTIC_RULE_COUNT,
      ideConfigChecks: CONFIG_CHECK_COUNT,
      totalChecks: TOTAL_CHECK_COUNT,
      byCategory
    },
    null,
    2
  )}\n`;

  return {
    "rules/rule-catalog.json": catalogJson,
    "rules/rule-severity.json": severityJson,
    "rules/rule-metadata.json": metadataJson
  };
}

const DELIVERABLE_DIRS = ["scripts", "references", "rules", "templates"];

function collectDeliverableRelPaths(extraPaths) {
  const rels = new Set(["SKILL.md", "scripts/aipwn-guard.mjs", ...extraPaths]);
  for (const sub of DELIVERABLE_DIRS) {
    const absSub = join(SKILL_ROOT, sub);
    if (!existsSync(absSub)) continue;
    for (const entry of readdirSync(absSub)) {
      const full = join(absSub, entry);
      if (statSync(full).isFile()) {
        rels.add(`${sub}/${entry}`);
      }
    }
  }
  return [...rels].sort((a, b) => a.localeCompare(b));
}

export function buildAllArtifacts() {
  const cliBundle = generateCliBundleSource();
  const actionBundle = generateActionBundleSource();
  const ruleFiles = buildRuleArtifacts();

  const generatedSkillFiles = {
    "scripts/aipwn-guard.mjs": cliBundle,
    ...ruleFiles
  };

  const relPaths = collectDeliverableRelPaths(Object.keys(generatedSkillFiles));
  const filesMap = {};
  const checksumLines = [];

  for (const rel of relPaths) {
    const buf =
      rel in generatedSkillFiles
        ? Buffer.from(generatedSkillFiles[rel], "utf8")
        : Buffer.from(normalizeLf(readFileSync(join(SKILL_ROOT, rel), "utf8")), "utf8");
    const hash = sha256Buffer(buf);
    filesMap[rel] = hash;
    checksumLines.push(`${hash}  ${rel}`);
  }

  const manifestJson = `${JSON.stringify(
    {
      schemaVersion: "1.0.0",
      name: "aipwn-guard",
      skillVersion: GUARD_VERSION,
      scannerVersion: GUARD_CORE_VERSION,
      rulesVersion: RULES_VERSION,
      license: "MIT",
      homepage: "https://aipwn.org/guard",
      skillUrl: "https://raw.githubusercontent.com/AIPwn/aipwn-guard/main/skills/aipwn-guard/SKILL.md",
      repository: "https://github.com/AIPwn/aipwn-guard",
      checks: {
        coreDetectionRules: DETERMINISTIC_RULE_COUNT,
        ideConfigChecks: CONFIG_CHECK_COUNT,
        totalChecks: TOTAL_CHECK_COUNT
      },
      supportedAgents: [
        { id: "claude-code", skillPath: "~/.claude/skills/aipwn-guard", hooks: "PreToolUse" },
        { id: "codex-cli", skillPath: "~/.agents/skills/aipwn-guard", hooks: "host-dependent" },
        { id: "cursor", skillPath: "~/.cursor/skills/aipwn-guard", hooks: "host-dependent" },
        { id: "hermes", skillPath: "~/.hermes/skills/aipwn-guard", hooks: "host-dependent" },
        { id: "antigravity", skillPath: "~/.gemini/config/skills/aipwn-guard", hooks: "host-dependent" }
      ],
      files: filesMap
    },
    null,
    2
  )}\n`;

  const sha256Sums = `${checksumLines.join("\n")}\n`;

  return {
    cliBundle,
    actionBundle,
    ruleFiles,
    manifestJson,
    sha256Sums
  };
}

function main() {
  const checkOnly = process.argv.includes("--check");
  const { cliBundle, actionBundle, ruleFiles, manifestJson, sha256Sums } = buildAllArtifacts();

  const expectedTargets = [
    { path: CLI_BUNDLE_OUT, content: cliBundle, executable: true },
    { path: ACTION_BUNDLE_OUT, content: actionBundle, executable: true },
    ...Object.entries(ruleFiles).map(([rel, content]) => ({
      path: join(SKILL_ROOT, rel),
      content,
      executable: false
    })),
    { path: join(SKILL_ROOT, "manifest.json"), content: manifestJson, executable: false },
    { path: join(SKILL_ROOT, "SHA256SUMS"), content: sha256Sums, executable: false }
  ];

  if (checkOnly) {
    const errors = [];
    for (const item of expectedTargets) {
      if (!existsSync(item.path)) {
        errors.push(`Missing generated artifact: ${item.path}`);
        continue;
      }
      const actual = normalizeLf(readFileSync(item.path, "utf8"));
      if (actual !== item.content) {
        errors.push(`Out-of-date generated artifact: ${item.path}`);
      }
    }
    if (errors.length > 0) {
      console.error("[build.mjs] Drift detected — run `node scripts/build.mjs`:");
      for (const err of errors) console.error(` - ${err}`);
      process.exit(1);
    }
    console.log(
      `[build.mjs] Verified CLI bundle, GitHub Action dist, rule exports (${TOTAL_CHECK_COUNT} checks), manifest.json, and SHA256SUMS are 100% up to date.`
    );
    return;
  }

  for (const item of expectedTargets) {
    mkdirSync(dirname(item.path), { recursive: true });
    writeFileSync(item.path, item.content, "utf8");
    if (item.executable) {
      try {
        chmodSync(item.path, 0o755);
      } catch {}
    }
  }
  console.log(
    `[build.mjs] Built aipwn-guard v${GUARD_VERSION} (${RULES_VERSION} · ${TOTAL_CHECK_COUNT} checks) -> CLI (${Buffer.byteLength(cliBundle)} B), Action (${Buffer.byteLength(actionBundle)} B), rules, manifest.json & SHA256SUMS.`
  );
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  main();
}
