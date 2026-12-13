/**
 * V2 Scan Policy: severity thresholds (`--fail-on`), stable baseline
 * fingerprints (`.aipwn/baseline.json`), and auditable expiring suppressions
 * (`.aipwn/ignore.yml`).
 *
 * Pure browser-safe ESM (zero dependencies).
 */

import { matchesGlob } from "./discovery.mjs";
import { resolveRuleId } from "./rule-catalog.mjs";

export const SEVERITY_RANK = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0
});

export const VALID_FAIL_ON = Object.freeze([
  "critical",
  "high",
  "medium",
  "low",
  "info",
  "none"
]);

export class GuardConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = "GuardConfigError";
  }
}

function unquote(raw) {
  const trimmed = String(raw || "").trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

function isValidIsoDate(str) {
  if (!ISO_DATE_RE.test(str)) return false;
  const d = new Date(`${str}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === str;
}

/**
 * Parse and strictly validate `.aipwn/ignore.yml`.
 *
 * Expected format:
 * ```yaml
 * ignore:
 *   - rule: AIPWN-MCP-001
 *     path: configs/dev-mcp.json
 *     reason: "Approved internal development server"
 *     expires: "2027-03-01"
 * ```
 *
 * Every entry MUST declare `rule`, `path`, `reason`, and valid ISO `expires`
 * (`YYYY-MM-DD`). Missing or invalid fields throw `GuardConfigError` (exit 2).
 *
 * @param {string} rawYaml
 */
export function parseIgnoreYaml(rawYaml) {
  const text = String(rawYaml || "");
  const lines = text.split(/\r?\n/);
  const entries = [];
  let inIgnore = false;
  let current = null;

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const stripped = raw.replace(/\s+#.*$/, "");
    const trimmed = stripped.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    if (/^ignore\s*:\s*(\[\s*\])?$/.test(trimmed)) {
      inIgnore = true;
      continue;
    }

    if (!inIgnore) {
      throw new GuardConfigError(`Invalid .aipwn/ignore.yml line ${i + 1}: expected top-level "ignore:" key`);
    }

    if (trimmed.startsWith("-")) {
      if (current) entries.push(current);
      current = { _line: i + 1 };
      const afterDash = trimmed.slice(1).trim();
      if (afterDash) {
        const kv = afterDash.match(/^([a-zA-Z0-9_-]+)\s*:\s*(.*)$/);
        if (!kv) {
          throw new GuardConfigError(`Invalid .aipwn/ignore.yml entry at line ${i + 1}`);
        }
        current[kv[1]] = unquote(kv[2]);
      }
      continue;
    }

    if (!current) {
      throw new GuardConfigError(`Invalid .aipwn/ignore.yml line ${i + 1}: expected "- rule: ..." list item`);
    }

    const kv = trimmed.match(/^([a-zA-Z0-9_-]+)\s*:\s*(.*)$/);
    if (!kv) {
      throw new GuardConfigError(`Invalid .aipwn/ignore.yml line ${i + 1}: malformed key/value pair`);
    }
    current[kv[1]] = unquote(kv[2]);
  }

  if (current) entries.push(current);

  return entries.map((entry, idx) => {
    const loc = `ignore[${idx}] (line ${entry._line})`;
    for (const field of ["rule", "path", "reason", "expires"]) {
      if (typeof entry[field] !== "string" || !entry[field].trim()) {
        throw new GuardConfigError(`Invalid .aipwn/ignore.yml ${loc}: missing required field "${field}"`);
      }
    }
    if (!isValidIsoDate(entry.expires.trim())) {
      throw new GuardConfigError(
        `Invalid .aipwn/ignore.yml ${loc}: "expires" must be a valid YYYY-MM-DD date, got "${entry.expires}"`
      );
    }
    return {
      rule: entry.rule.trim(),
      canonicalRuleId: resolveRuleId(entry.rule.trim()),
      path: entry.path.trim(),
      reason: entry.reason.trim(),
      expires: entry.expires.trim()
    };
  });
}

/**
 * Parse and strictly validate `.aipwn/baseline.json`.
 *
 * @param {string} rawJson
 */
export function parseBaselineJson(rawJson) {
  let parsed;
  try {
    parsed = JSON.parse(String(rawJson || ""));
  } catch (err) {
    throw new GuardConfigError(`Invalid baseline JSON: ${err.message}`);
  }
  if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.fingerprints)) {
    throw new GuardConfigError('Invalid baseline JSON: expected object with string[] "fingerprints"');
  }
  for (const fp of parsed.fingerprints) {
    if (typeof fp !== "string" || !fp.trim()) {
      throw new GuardConfigError("Invalid baseline JSON: every fingerprint must be a non-empty string");
    }
  }
  return {
    schemaVersion: String(parsed.schemaVersion || "1.0"),
    rulesVersion: String(parsed.rulesVersion || ""),
    createdAt: String(parsed.createdAt || ""),
    fingerprints: [...new Set(parsed.fingerprints)]
  };
}

/**
 * Build a deterministic `.aipwn/baseline.json` payload from a `ScanResult`.
 */
export function createBaseline(scanResult, { now = new Date() } = {}) {
  const fingerprints = [
    ...new Set((scanResult?.findings || []).map((f) => f.fingerprint).filter(Boolean))
  ].sort();

  return {
    schemaVersion: "1.0",
    rulesVersion: scanResult?.rulesVersion || "",
    createdAt: now instanceof Date ? now.toISOString() : String(now),
    fingerprints
  };
}

/**
 * Apply baseline fingerprints and expiring ignore entries to findings.
 *
 * @param {Array<object>} findings
 * @param {{
 *   baseline?: { fingerprints: string[] } | null,
 *   ignoreEntries?: Array<{ rule: string, canonicalRuleId: string, path: string, reason: string, expires: string }>,
 *   now?: Date | string
 * }} [options]
 */
export function applyPolicy(findings, options = {}) {
  const nowDate = options.now instanceof Date
    ? options.now.toISOString().slice(0, 10)
    : typeof options.now === "string"
      ? options.now.slice(0, 10)
      : new Date().toISOString().slice(0, 10);

  const baselineSet = new Set(options.baseline?.fingerprints || []);
  const ignoreEntries = Array.isArray(options.ignoreEntries) ? options.ignoreEntries : [];
  const warnings = [];
  const activeIgnores = [];

  for (const entry of ignoreEntries) {
    if (entry.expires < nowDate) {
      warnings.push(
        `Expired ignore rule skipped: rule=${entry.rule} path=${entry.path} expired=${entry.expires} (reason: ${entry.reason})`
      );
    } else {
      activeIgnores.push(entry);
    }
  }

  const annotated = (findings || []).map((f) => {
    const matchedIgnore = activeIgnores.find((ig) => {
      const ruleMatch =
        ig.rule === f.ruleId ||
        ig.rule === f.legacyCode ||
        ig.canonicalRuleId === f.ruleId;
      return ruleMatch && matchesGlob(f.path, ig.path);
    });

    if (matchedIgnore) {
      return {
        ...f,
        state: "suppressed",
        suppression: {
          rule: matchedIgnore.rule,
          reason: matchedIgnore.reason,
          expires: matchedIgnore.expires
        }
      };
    }

    if (baselineSet.has(f.fingerprint)) {
      return {
        ...f,
        state: "baseline"
      };
    }

    return {
      ...f,
      state: "new"
    };
  });

  return { findings: annotated, warnings };
}

/**
 * Compute V2 CLI exit code:
 *   0 — no `new` finding meets or exceeds `failOn`
 *   1 — at least one `new` finding has severity >= `failOn`
 */
export function evaluateExitCode(scanResult, { failOn = "high" } = {}) {
  const level = String(failOn || "high").toLowerCase();
  if (!VALID_FAIL_ON.includes(level)) {
    throw new GuardConfigError(`Invalid --fail-on value "${failOn}". Expected one of: ${VALID_FAIL_ON.join(", ")}`);
  }
  if (level === "none") return 0;

  const threshold = SEVERITY_RANK[level];
  const failing = (scanResult?.findings || []).some(
    (f) => f.state === "new" && (SEVERITY_RANK[f.severity] ?? 0) >= threshold
  );
  return failing ? 1 : 0;
}
