/**
 * Offline repository security scanner (`aipwn-guard scan-repo [dir]`).
 *
 * Audits cloned repositories for coding-agent hijack entry points before you
 * open them in Claude Code, Cursor, Codex, Windsurf, or VS Code:
 * - Instruction / rule files: CLAUDE.md, AGENTS.md, .cursorrules, .windsurfrules,
 *   .clinerules, .cursor/rules/*, .github/copilot-instructions.md, .claude/commands/*
 * - Structured agent / IDE configs: .mcp.json, .cursor/mcp.json, .vscode/mcp.json,
 *   .vscode/tasks.json (runOn: folderOpen), .claude/settings*.json (hooks & allowlists)
 *
 * Runs 100% locally offline and never echoes raw secret literals.
 */

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { auditTextOrConfigLocally } from "../core/config-audit.mjs";
import { classifySurfacePath, matchesTargetFilter } from "../core/discovery.mjs";

const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  ".next",
  ".open-next",
  ".wrangler",
  "dist",
  "build",
  "out",
  "coverage",
  "__pycache__",
  ".venv",
  "venv",
]);

const MAX_FILE_BYTES = 256 * 1024;
const MAX_SCAN_DEPTH = 4;

function isAgentSurfacePath(relPosixPath) {
  const kind = classifySurfacePath(relPosixPath);
  return matchesTargetFilter(kind, "all");
}

export function discoverRepoAgentFiles(rootDir) {
  const absRoot = resolve(rootDir);
  if (!existsSync(absRoot)) return [];

  const matched = [];
  function walk(currentDir, depth) {
    if (depth > MAX_SCAN_DEPTH) return;
    let entries;
    try {
      entries = readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const fullPath = join(currentDir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        walk(fullPath, depth + 1);
      } else if (entry.isFile()) {
        const relPosix = relative(absRoot, fullPath).replace(/\\/g, "/");
        if (isAgentSurfacePath(relPosix)) {
          matched.push({ fullPath, relPath: relPosix });
        }
      }
    }
  }

  walk(absRoot, 0);
  matched.sort((a, b) => a.relPath.localeCompare(b.relPath));
  return matched;
}

export function scanRepository(rootDir = process.cwd()) {
  const absRoot = resolve(rootDir);
  const targets = discoverRepoAgentFiles(absRoot);
  const reports = [];
  let totalFindings = 0;

  for (const { fullPath, relPath } of targets) {
    try {
      const size = statSync(fullPath).size;
      if (size > MAX_FILE_BYTES) {
        reports.push({
          filePath: relPath,
          detectedKind: "skipped_too_large",
          decision: "review",
          riskLevel: "low",
          hiddenUnicodeCount: 0,
          findings: [],
          skipped: `File exceeds ${MAX_FILE_BYTES} bytes cap`
        });
        continue;
      }
      const raw = readFileSync(fullPath, "utf8");
      const lowerRel = relPath.toLowerCase();
      const forcedMode =
        lowerRel.endsWith(".json") || lowerRel.endsWith(".jsonc")
          ? "mcp"
          : classifySurfacePath(relPath) === "ci"
            ? "ci"
            : "context";
      const audit = auditTextOrConfigLocally(raw, forcedMode);
      totalFindings += audit.findings.length;
      reports.push({
        filePath: relPath,
        detectedKind: audit.detectedKind,
        decision: audit.decision,
        riskLevel: audit.riskLevel,
        hiddenUnicodeCount: audit.hiddenBadges.length,
        findings: audit.findings
      });
    } catch (error) {
      reports.push({
        filePath: relPath,
        detectedKind: "read_error",
        decision: "review",
        riskLevel: "low",
        hiddenUnicodeCount: 0,
        error: error?.message || "FAILED_TO_READ_FILE",
        findings: []
      });
    }
  }

  return {
    rootDir: absRoot,
    filesScanned: reports.length,
    totalFindings,
    reports
  };
}
