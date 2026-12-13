/**
 * Offline MCP and coding-agent config scanner powered by AIPwn's shared
 * deterministic auditor (`engine/core/config-audit.mjs`).
 * Supports .mcp.json, .claude.json, .claude/settings.json, .cursor/mcp.json,
 * .vscode/mcp.json (`servers`), .vscode/tasks.json, opencode.json(c),
 * .gemini/settings.json, devcontainer.json, and Windsurf mcp_config.json.
 * Never prints secret literals.
 */

import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { scanStructuredConfig } from "../core/config-audit.mjs";
import { parseJsonc } from "../core/parsers/jsonc.mjs";

export function discoverMcpConfigPaths({ cwd = process.cwd(), homeDir = homedir() } = {}) {
  const candidates = [
    join(homeDir, ".claude.json"),
    join(homeDir, ".claude", "settings.json"),
    join(cwd, ".claude", "settings.json"),
    join(cwd, ".claude", "settings.local.json"),
    join(cwd, ".mcp.json"),
    join(cwd, "opencode.json"),
    join(cwd, "opencode.jsonc"),
    join(cwd, ".gemini", "settings.json"),
    join(homeDir, ".gemini", "settings.json"),
    join(homeDir, ".config", "opencode", "opencode.json"),
    join(homeDir, ".config", "opencode", "opencode.jsonc"),
    join(cwd, ".cursor", "mcp.json"),
    join(homeDir, ".cursor", "mcp.json"),
    join(cwd, ".vscode", "mcp.json"),
    join(homeDir, ".codeium", "windsurf", "mcp_config.json")
  ];
  const seen = new Set();
  const existing = [];
  for (const candidate of candidates) {
    const abs = resolve(candidate);
    if (seen.has(abs)) continue;
    seen.add(abs);
    if (existsSync(abs)) existing.push(abs);
  }
  return existing;
}

export function scanMcpConfigObject(config, filePath = "<memory>") {
  const result = scanStructuredConfig(config, filePath);
  return {
    filePath: result.filePath,
    detectedKind: result.detectedKind,
    serversScanned: result.serversScanned || result.entriesScanned,
    findings: result.findings
  };
}

export function scanMcpFiles(paths) {
  const results = [];
  for (const filePath of paths) {
    try {
      const raw = readFileSync(filePath, "utf8");
      const parsed = parseJsonc(raw);
      results.push(scanMcpConfigObject(parsed, filePath));
    } catch (error) {
      results.push({
        filePath,
        detectedKind: "parse_error",
        serversScanned: 0,
        error: error?.message || "FAILED_TO_PARSE_CONFIG",
        findings: []
      });
    }
  }
  return results;
}
