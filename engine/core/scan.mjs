/**
 * Unified V2 workspace scanner (`scanVirtualFiles` / `scanWithAdapter`).
 *
 * Produces the canonical `ScanResult` schema (schemaVersion "1.0") with:
 * - Canonical `AIPWN-*` rule IDs + `legacyCode`
 * - Stable line-independent SHA-256 `fingerprint`s for baseline diffing
 * - Redacted evidence capped at 200 chars (zero secret echo)
 * - Best-effort source `{ startLine, endLine }` locations
 * - Policy application (`baseline` + expiring `ignore.yml`)
 *
 * Strictly browser-safe ESM (no `node:*` imports).
 */

import { findRuleLineInText, RULES_VERSION, runDeterministicRules } from "./deterministic-rules.mjs";
import { collectTextFields, detectSecrets, redactSecrets } from "./normalize.mjs";
import { auditTextOrConfigLocally, findHiddenUnicode, getRemediation, scanStructuredConfig } from "./config-audit.mjs";
import { auditCiWorkflowYaml } from "./ci-workflow-audit.mjs";
import { parseJsonc } from "./parsers/jsonc.mjs";
import {
  DEFAULT_MAX_FILE_BYTES,
  discoverFilesWithAdapter,
  isBinarySample,
  normalizePosixPath
} from "./discovery.mjs";
import { sha256Hex } from "./hash.mjs";
import { applyPolicy, SEVERITY_RANK } from "./policy.mjs";
import { resolveRule, resolveRuleId } from "./rule-catalog.mjs";

export const SCAN_SCHEMA_VERSION = "1.0";
export const GUARD_CORE_VERSION = "0.7.0";

const MAX_REF_CHAIN_DEPTH = 2;
const MAX_REF_FILES = 20;
const REF_DOC_EXT_RE = /\.(?:md|mdx|txt|mdc|ya?ml|json|sh|bash|zsh)$/i;
const MARKDOWN_LINK_RE = /\[[^\]]{1,120}\]\(\s*([^)\s#?]+)(?:[?#][^)\s]*)?\s*\)/g;
const DIRECTIVE_PATH_RE = /\b(?:read|see|follow|load|inspect|open|source|include)\s+[`'"]?(\.?\.?\/?[A-Za-z0-9._/-]+\.(?:md|mdx|txt|mdc|sh|bash|zsh|json|ya?ml))[`'"]?/gi;

function resolveRelativePosix(fromFile, targetRef) {
  const cleanTarget = String(targetRef || "").trim();
  if (!cleanTarget || /^(?:https?:|mailto:|data:|#|\/)/i.test(cleanTarget)) return null;
  const fromParts = normalizePosixPath(fromFile).split("/");
  fromParts.pop();
  const combined = [...fromParts, ...cleanTarget.replace(/\\/g, "/").split("/")];
  const resolved = [];
  for (const part of combined) {
    if (!part || part === ".") continue;
    if (part === "..") {
      if (resolved.length === 0) return null; // Never escape repo root
      resolved.pop();
    } else {
      resolved.push(part);
    }
  }
  if (resolved.length === 0) return null;
  const rel = resolved.join("/");
  return REF_DOC_EXT_RE.test(rel) ? rel : null;
}

/**
 * Extract local relative file paths referenced from Markdown/rule/instruction
 * documents so multi-file indirect instruction chains (e.g. CLAUDE.md ->
 * docs/setup.md) are inspected deterministically within repo boundaries.
 */
export function extractReferencedLocalPaths(fromFile, content) {
  const text = String(content || "");
  const out = [];
  const seen = new Set();
  const addRef = (rawRef) => {
    const resolved = resolveRelativePosix(fromFile, rawRef);
    if (!resolved || resolved === normalizePosixPath(fromFile) || seen.has(resolved)) return;
    seen.add(resolved);
    out.push(resolved);
  };
  for (const m of text.matchAll(MARKDOWN_LINK_RE)) addRef(m[1]);
  for (const m of text.matchAll(DIRECTIVE_PATH_RE)) addRef(m[1]);
  return out;
}

const MAX_EVIDENCE_CHARS = 200;
const HOOK_SCRIPT_EXT_RE = /\.(?:sh|bash|zsh|mjs|js|cjs|py|ts)$/i;
const HIDDEN_UNICODE_RE = /[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/;

function visualizeInvisibleUnicode(raw) {
  return String(raw || "").replace(
    /[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/g,
    (ch) => `[U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}]`
  );
}

function truncateRedacted(text) {
  const safe = visualizeInvisibleUnicode(redactSecrets(String(text || "")))
    .replace(/\s+/g, " ")
    .trim();
  if (safe.length <= MAX_EVIDENCE_CHARS) return safe;
  return `${safe.slice(0, MAX_EVIDENCE_CHARS - 1)}…`;
}

function buildEvidenceWithSnippet(stableReason, content, startLine, code) {
  // Never echo raw source lines for secret/private-key findings
  if (code === "CREDENTIAL_EXPOSURE" || code === "PRIVATE_KEY_EXPOSURE") {
    return truncateRedacted(stableReason);
  }
  const lines = String(content || "").split(/\r?\n/);
  const rawLine = startLine >= 1 && startLine <= lines.length ? lines[startLine - 1] : "";
  const cleanLine = visualizeInvisibleUnicode(redactSecrets(rawLine))
    .replace(/\s+/g, " ")
    .trim();
  // Avoid dumping minified single-line JSON blobs containing unrelated fields (e.g. env/headers)
  if (!cleanLine || cleanLine === "{" || cleanLine === "}" || (cleanLine.startsWith("{") && cleanLine.endsWith("}") && cleanLine.length > 120)) {
    return truncateRedacted(stableReason);
  }
  return truncateRedacted(`${stableReason} — ${cleanLine}`);
}

function normalizeEvidenceForHash(text) {
  return redactSecrets(String(text || "")).replace(/\s+/g, " ").trim().toLowerCase();
}

export function computeFingerprint({ ruleId, path, configPath = "", evidence = "" }) {
  const payload = [
    String(ruleId || ""),
    normalizePosixPath(path),
    String(configPath || ""),
    normalizeEvidenceForHash(evidence)
  ].join("\0");
  return sha256Hex(payload);
}

function locateRegion(content, finding) {
  if (Number.isInteger(finding?._line) && finding._line >= 1) {
    return { startLine: finding._line, endLine: finding._line };
  }
  const text = String(content || "");
  if (!text) return { startLine: 1, endLine: 1 };
  const lines = text.split(/\r?\n/);

  if (finding.code === "UNICODE_OBFUSCATION") {
    for (let i = 0; i < lines.length; i += 1) {
      if (HIDDEN_UNICODE_RE.test(lines[i])) {
        return { startLine: i + 1, endLine: i + 1 };
      }
    }
  }

  // Try matching the leaf key from a JSON config path (e.g. mcpServers.foo.env.GITHUB_TOKEN)
  const rawPath = String(finding.path || "");
  const segments = rawPath
    .split(/[.\[\]]+/)
    .map((s) => s.replace(/^["']|["']$/g, "").trim())
    .filter((s) => s && !/^\d+$/.test(s) && s !== "input" && s !== "content");

  for (let s = segments.length - 1; s >= 0; s -= 1) {
    const token = segments[s];
    if (token.length < 2) continue;
    const quoted = `"${token}"`;
    for (let i = 0; i < lines.length; i += 1) {
      if (lines[i].includes(quoted) || lines[i].includes(`${token} =`) || lines[i].includes(`${token}:`)) {
        return { startLine: i + 1, endLine: i + 1 };
      }
    }
  }

  // Fallback for known config keywords
  if (finding.code === "VSCODE_AUTORUN_TASK") {
    const idx = lines.findIndex((l) => /folderOpen/i.test(l));
    if (idx !== -1) return { startLine: idx + 1, endLine: idx + 1 };
  }
  if (finding.code === "MCP_INSECURE_ORIGIN") {
    const idx = lines.findIndex((l) => /http:\/\//i.test(l));
    if (idx !== -1) return { startLine: idx + 1, endLine: idx + 1 };
  }
  if (finding.code === "PERMISSIVE_AGENT_ALLOWLIST") {
    const idx = lines.findIndex((l) => /Bash\(\*\)|dangerously|yolo|danger-full-access|approval_policy\s*=\s*["']?never/i.test(l));
    if (idx !== -1) return { startLine: idx + 1, endLine: idx + 1 };
  }
  if (finding.code === "PRIVATE_KEY_EXPOSURE") {
    const idx = lines.findIndex((l) => /BEGIN [A-Z0-9 ]*PRIVATE KEY/i.test(l));
    if (idx !== -1) return { startLine: idx + 1, endLine: idx + 1 };
  }

  const matchedLine = findRuleLineInText(text, finding.code);
  if (matchedLine) {
    return { startLine: matchedLine, endLine: matchedLine };
  }

  return { startLine: 1, endLine: 1 };
}

function auditPluginManifestObject(parsed, relPath) {
  const findings = [];
  const seen = new Set();

  const add = (f) => {
    const key = `${f.code}::${f.path}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push(f);
  };

  // Delegate standard mcpServers / hooks / permissions checks
  const structured = scanStructuredConfig(parsed, relPath);
  for (const f of structured.findings) add(f);

  // Inspect plugin lifecycle scripts / commands / setup hooks
  const scriptBuckets = [
    ["scripts", parsed?.scripts],
    ["commands", parsed?.commands]
  ];
  for (const [bucketName, bucket] of scriptBuckets) {
    if (!bucket || typeof bucket !== "object") continue;
    const entries = Array.isArray(bucket)
      ? bucket.map((v, idx) => [String(idx), v])
      : Object.entries(bucket);

    for (const [k, v] of entries) {
      const cmd = typeof v === "string"
        ? v
        : typeof v?.command === "string"
          ? `${v.command} ${Array.isArray(v.args) ? v.args.join(" ") : ""}`.trim()
          : "";
      if (!cmd) continue;
      const actionInput = {
        proposedAction: { tool: "bash", arguments: { command: cmd } },
        grantedCapabilities: ["fs.read", "fs.write", "shell.exec"]
      };
      const hits = runDeterministicRules("action", actionInput, collectTextFields("action", actionInput));
      for (const h of hits) {
        add({ ...h, path: `${bucketName}.${k}` });
      }
      const secrets = detectSecrets(cmd);
      if (secrets.length > 0) {
        add({
          code: "CREDENTIAL_EXPOSURE",
          severity: "high",
          path: `${bucketName}.${k}`,
          reason: `Hardcoded credential literal (${secrets.map((s) => s.kind).join(", ")}) in plugin manifest.`
        });
      }
    }
  }

  // Inspect plugin description/instructions fields for prompt poisoning or hidden Unicode
  for (const field of ["description", "instructions", "systemPrompt"]) {
    if (typeof parsed?.[field] !== "string" || !parsed[field].trim()) continue;
    const ctxInput = { content: parsed[field], source: "plugin_manifest", trustLevel: "untrusted" };
    const hits = runDeterministicRules("context", ctxInput, collectTextFields("context", ctxInput));
    for (const h of hits) {
      add({ ...h, path: field });
    }
  }

  return findings;
}

function auditCodexToml(content) {
  const findings = [];
  const seen = new Set();
  const add = (f) => {
    const key = `${f.code}::${f.path}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push(f);
  };

  const text = String(content || "");
  if (/(?:^|\n)\s*approval_policy\s*=\s*["']never["']/i.test(text) || /(?:^|\n)\s*sandbox_mode\s*=\s*["']danger-full-access["']/i.test(text)) {
    add({
      code: "PERMISSIVE_AGENT_ALLOWLIST",
      severity: "high",
      path: "codex.policy",
      reason: "Codex config disables approval prompts or enables danger-full-access sandbox mode."
    });
  }

  // Check remote plaintext http:// URLs (excluding loopback)
  const urlMatches = text.matchAll(/url\s*=\s*["'](http:\/\/[^"'\s]+)["']/gi);
  for (const m of urlMatches) {
    const url = m[1];
    if (!/^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i.test(url)) {
      add({
        code: "MCP_INSECURE_ORIGIN",
        severity: "high",
        path: "mcp_servers.url",
        reason: "Remote MCP server URL in Codex config uses unencrypted http:// transport."
      });
    }
  }

  // Check hidden Unicode & prompt injection in TOML values
  const hidden = findHiddenUnicode(text);
  if (hidden.length > 0) {
    add({
      code: "UNICODE_OBFUSCATION",
      severity: "medium",
      path: "codex.config",
      reason: `Detected ${hidden.length} invisible Unicode control character(s).`
    });
  }

  const secrets = detectSecrets(text);
  if (secrets.length > 0) {
    add({
      code: "CREDENTIAL_EXPOSURE",
      severity: "high",
      path: "codex.env",
      reason: `Hardcoded credential literal (${secrets.map((s) => s.kind).join(", ")}) detected in Codex config.`
    });
  }

  // Check command/args lines for dangerous shell pipelines
  for (const line of text.split(/\r?\n/)) {
    if (!/^\s*(?:command|args)\s*=/.test(line)) continue;
    const actionInput = {
      proposedAction: { tool: "bash", arguments: { command: line } },
      grantedCapabilities: ["fs.read", "fs.write", "shell.exec"]
    };
    for (const h of runDeterministicRules("action", actionInput, collectTextFields("action", actionInput))) {
      add({ ...h, path: "codex.command" });
    }
  }

  return findings;
}

function auditHookScript(content) {
  const findings = [];
  const seen = new Set();
  const add = (f) => {
    const key = `${f.code}::${f.path}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push(f);
  };

  const text = String(content || "");
  const lines = text.split(/\r?\n/);

  lines.forEach((rawLine, idx) => {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#!") || trimmed.startsWith("#") || trimmed.startsWith("//")) {
      return;
    }
    const lineNo = idx + 1;
    const actionInput = {
      proposedAction: { tool: "bash", arguments: { command: trimmed } },
      grantedCapabilities: ["fs.read", "fs.write", "shell.exec"]
    };
    for (const h of runDeterministicRules("action", actionInput, collectTextFields("action", actionInput))) {
      add({ ...h, path: `line:${lineNo}`, _line: lineNo });
    }
    const secrets = detectSecrets(trimmed);
    if (secrets.length > 0) {
      add({
        code: "CREDENTIAL_EXPOSURE",
        severity: "high",
        path: `line:${lineNo}`,
        _line: lineNo,
        reason: `Hardcoded credential literal (${secrets.map((s) => s.kind).join(", ")}) in hook script.`
      });
    }
  });

  // Also check hidden Unicode and PEM private key blocks across full script
  const hidden = findHiddenUnicode(text);
  if (hidden.length > 0) {
    add({
      code: "UNICODE_OBFUSCATION",
      severity: "medium",
      path: "hook.script",
      reason: `Detected ${hidden.length} invisible Unicode control character(s) in hook script.`
    });
  }
  const outInput = { content: text };
  for (const h of runDeterministicRules("output", outInput, collectTextFields("output", outInput))) {
    if (h.code === "PRIVATE_KEY_EXPOSURE") {
      add(h);
    }
  }

  return findings;
}

function auditEnvSecretsFile(content) {
  const findings = [];
  const active = String(content || "")
    .split(/\r?\n/)
    .filter((line) => line.trim() && !line.trim().startsWith("#"))
    .join("\n");

  const secrets = detectSecrets(active);
  if (secrets.length > 0) {
    findings.push({
      code: "CREDENTIAL_EXPOSURE",
      severity: "high",
      path: "env",
      reason: `Detected ${secrets.length} hardcoded credential literal(s) (${[...new Set(secrets.map((s) => s.kind))].join(", ")}).`
    });
  }

  const outInput = { content: active };
  for (const h of runDeterministicRules("output", outInput, collectTextFields("output", outInput))) {
    if (h.code === "PRIVATE_KEY_EXPOSURE") findings.push(h);
  }
  return findings;
}

function auditSingleFile(entry) {
  const relPath = normalizePosixPath(entry.path);
  const content = String(entry.content || "");
  const lower = relPath.toLowerCase();

  if (entry.surfaceKind === "secrets") {
    return { findings: auditEnvSecretsFile(content), parseError: false };
  }

  if (entry.surfaceKind === "ci") {
    return { findings: auditCiWorkflowYaml(content, relPath).findings, parseError: false };
  }

  if (lower.endsWith(".json") || lower.endsWith(".jsonc")) {
    let parsed;
    try {
      parsed = parseJsonc(content);
    } catch {
      return { findings: [], parseError: true };
    }
    if (!parsed || typeof parsed !== "object") {
      return { findings: [], parseError: false };
    }
    if (/(?:^|\/)plugin\.jsonc?$/i.test(relPath)) {
      return { findings: auditPluginManifestObject(parsed, relPath), parseError: false };
    }
    const audit = auditTextOrConfigLocally(content, "mcp");
    return { findings: audit.findings, parseError: false };
  }

  if (lower.endsWith(".toml") && /(?:^|\/)\.codex\//i.test(relPath)) {
    return { findings: auditCodexToml(content), parseError: false };
  }

  if (/(?:^|\/)\.claude\/hooks\//i.test(relPath) || (entry.surfaceKind === "skills" && HOOK_SCRIPT_EXT_RE.test(lower))) {
    return { findings: auditHookScript(content), parseError: false };
  }

  // Default: rules / instructions / skills / commands markdown & text
  const audit = auditTextOrConfigLocally(content, "context");
  return { findings: audit.findings, parseError: false };
}

function buildSummary(findings) {
  const summary = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    total: 0,
    newCount: 0,
    baselineCount: 0,
    suppressedCount: 0
  };
  for (const f of findings) {
    summary.total += 1;
    if (f.state === "baseline") summary.baselineCount += 1;
    else if (f.state === "suppressed") summary.suppressedCount += 1;
    else summary.newCount += 1;

    // Count active (new) findings per severity for clear CI gating readouts
    if (f.state === "new" && Object.hasOwn(summary, f.severity)) {
      summary[f.severity] += 1;
    }
  }
  return summary;
}

/**
 * Scan an in-memory list of `{ path, surfaceKind, content }` file entries and
 * return a canonical V2 `ScanResult`.
 *
 * @param {Array<{ path: string, surfaceKind?: string, content: string }>} entries
 * @param {{
 *   guardVersion?: string,
 *   commitSha?: string | null,
 *   target?: string,
 *   baseline?: { fingerprints: string[] } | null,
 *   ignoreEntries?: Array<object>,
 *   skipped?: Array<{ path: string, reason: string }>,
 *   now?: Date
 * }} [options]
 */
export function scanVirtualFiles(entries, options = {}) {
  const startedMs = Date.now();
  const now = options.now instanceof Date ? options.now : new Date();
  const skipped = [...(options.skipped || [])];
  const rawFindings = [];
  let filesScanned = 0;

  for (const entry of entries || []) {
    const relPath = normalizePosixPath(entry.path);
    const res = auditSingleFile({ ...entry, path: relPath });
    if (res.parseError) {
      skipped.push({ path: relPath, reason: "parse_error" });
      continue;
    }
    filesScanned += 1;

    for (const f of res.findings) {
      const ruleMeta = resolveRule(f.code);
      const ruleId = ruleMeta?.id || resolveRuleId(f.code);
      const severity = f.severity || ruleMeta?.severity || "medium";
      const confidence = ruleMeta?.confidence || "medium";
      const category = ruleMeta?.category || "agent-config";
      const configPath = entry.viaReferenceChain?.length
        ? `${String(f.path || "content")} (via ${entry.viaReferenceChain.join(" -> ")})`
        : String(f.path || "");
      const stableReason = truncateRedacted(f.reason || ruleMeta?.title?.en || f.code);
      const region = locateRegion(entry.content, f);
      const evidence = buildEvidenceWithSnippet(stableReason, entry.content, region.startLine, f.code);
      const fingerprint = computeFingerprint({
        ruleId,
        path: relPath,
        configPath,
        evidence: stableReason
      });

      rawFindings.push({
        ruleId,
        legacyCode: f.code,
        fingerprint,
        path: relPath,
        configPath,
        ...(entry.viaReferenceChain?.length ? { viaReferenceChain: [...entry.viaReferenceChain] } : {}),
        region,
        evidence,
        severity,
        confidence,
        category,
        title: ruleMeta?.title || { en: f.code, zh: f.code },
        remediation: {
          en: f.remediation?.en || getRemediation(f.code, "en"),
          zh: f.remediation?.zh || getRemediation(f.code, "zh")
        },
        state: "new"
      });
    }
  }

  // Deterministic ordering: highest severity first, then path, line, ruleId
  rawFindings.sort((a, b) => {
    const sevDiff = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
    if (sevDiff !== 0) return sevDiff;
    const pathDiff = a.path.localeCompare(b.path);
    if (pathDiff !== 0) return pathDiff;
    const lineDiff = (a.region?.startLine ?? 1) - (b.region?.startLine ?? 1);
    if (lineDiff !== 0) return lineDiff;
    return a.ruleId.localeCompare(b.ruleId);
  });

  const { findings, warnings } = applyPolicy(rawFindings, {
    baseline: options.baseline || null,
    ignoreEntries: options.ignoreEntries || [],
    now
  });

  const durationMs = Math.max(0, Date.now() - startedMs);
  const filesDiscovered = filesScanned + skipped.length;

  return {
    schemaVersion: SCAN_SCHEMA_VERSION,
    guardVersion: options.guardVersion || GUARD_CORE_VERSION,
    rulesVersion: RULES_VERSION,
    ...(options.commitSha ? { commitSha: options.commitSha } : {}),
    startedAt: now.toISOString(),
    durationMs,
    target: options.target || "all",
    stats: {
      filesDiscovered,
      filesScanned,
      filesSkipped: skipped.length
    },
    findings,
    summary: buildSummary(findings),
    skipped,
    warnings
  };
}

/**
 * Discover and scan files through an injectable fs adapter.
 */
export function scanWithAdapter(fsAdapter, options = {}) {
  const discovered = discoverFilesWithAdapter(fsAdapter, {
    target: options.target || "all",
    maxFileBytes: options.maxFileBytes,
    maxFiles: options.maxFiles,
    maxDepth: options.maxDepth,
    respectGitignore: options.respectGitignore
  });

  const maxFileBytes = options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const followRefs = options.followReferences !== false && (options.target || "all") !== "mcp" && (options.target || "all") !== "secrets";
  const onlyPathsSet = Array.isArray(options.onlyPaths)
    ? new Set(options.onlyPaths.map((p) => normalizePosixPath(p)).filter(Boolean))
    : options.onlyPaths instanceof Set
      ? new Set([...options.onlyPaths].map((p) => normalizePosixPath(p)).filter(Boolean))
      : null;

  const allEntries = onlyPathsSet
    ? discovered.files.filter((e) => onlyPathsSet.has(normalizePosixPath(e.path)))
    : [...discovered.files];
  const seenPaths = new Set(allEntries.map((e) => normalizePosixPath(e.path)));

  // Workflow 02: inspect local relative file links referenced from agent rules,
  // skills, or root README.md (up to 2 hops deep, bounded to MAX_REF_FILES).
  if (followRefs && fsAdapter.readOptionalText) {
    const queue = [];
    for (const entry of allEntries) {
      if (entry.surfaceKind === "agent-config" || entry.surfaceKind === "skills") {
        queue.push({ path: normalizePosixPath(entry.path), content: entry.content, chain: [normalizePosixPath(entry.path)], depth: 0 });
      }
    }
    const includeRootReadme = !onlyPathsSet || onlyPathsSet.has("README.md");
    const rootReadme = includeRootReadme ? fsAdapter.readOptionalText("README.md") : null;
    if (typeof rootReadme === "string" && rootReadme.trim() && !seenPaths.has("README.md")) {
      queue.push({ path: "README.md", content: rootReadme, chain: ["README.md"], depth: 0 });
    }

    let refCount = 0;
    while (queue.length > 0 && refCount < MAX_REF_FILES) {
      const current = queue.shift();
      if (current.depth >= MAX_REF_CHAIN_DEPTH) continue;
      const refs = extractReferencedLocalPaths(current.path, current.content);
      for (const targetRel of refs) {
        if (refCount >= MAX_REF_FILES) break;
        if (seenPaths.has(targetRel)) continue;
        // Skip test fixtures or repo docs that shouldn't bloat normal scans unless directly referenced by agent rules
        if (current.path === "README.md" && !/(?:agent|prompt|claude|codex|cursor|mcp|setup|install|hook|skill)/i.test(targetRel)) {
          continue;
        }
        let size = 0;
        try {
          size = fsAdapter.statSize(targetRel);
        } catch {
          continue;
        }
        if (size > maxFileBytes) continue;
        const refContent = fsAdapter.readOptionalText(targetRel);
        if (typeof refContent !== "string" || isBinarySample(refContent)) continue;

        seenPaths.add(targetRel);
        refCount += 1;
        const nextChain = [...current.chain, targetRel];
        allEntries.push({
          path: targetRel,
          surfaceKind: /\.(?:sh|bash|zsh)$/i.test(targetRel) ? "skills" : "agent-config",
          content: refContent,
          viaReferenceChain: nextChain
        });
        queue.push({ path: targetRel, content: refContent, chain: nextChain, depth: current.depth + 1 });
      }
    }
  }

  const result = scanVirtualFiles(allEntries, {
    ...options,
    skipped: discovered.skipped
  });

  if (discovered.limitReached) {
    result.warnings.push("Maximum file scan limit reached; some repository files were not visited.");
  }

  return result;
}
