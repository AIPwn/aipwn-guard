/**
 * Personal AI Coding Agent Environment Auditor (`aipwn-guard audit-env`).
 *
 * Read-only, 100% offline audit of installed coding-agent configuration files,
 * MCP manifests, hooks, and third-party skills across:
 *   - Claude Code (~/.claude.json, ~/.claude/settings.json, ~/.claude/hooks/*, ~/.claude/skills/*)
 *   - Claude Desktop (macOS Application Support & Linux ~/.config/Claude)
 *   - OpenAI Codex (~/.codex/config.toml, ~/.agents/skills/*, ~/.codex/skills/*)
 *   - Cursor (~/.cursor/mcp.json, ~/.cursor/skills/*)
 *   - Windsurf (~/.codeium/windsurf/mcp_config.json)
 *
 * Strictly skips test/example/fixture folders inside installed skills so benign
 * security tools (including aipwn-guard itself) never self-flag their test vectors.
 */

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { join, relative, resolve } from "node:path";
import { scanVirtualFiles } from "../core/scan.mjs";

const MAX_FILE_BYTES = 256 * 1024;
const SKIP_SKILL_SUBDIRS = new Set(["examples", "tests", "test", "fixtures", "node_modules", ".git", "dist"]);
const SKILL_FILE_RE = /^(?:SKILL\.md|plugin\.json|marketplace\.json)$/i;
const HOOK_EXT_RE = /\.(?:sh|bash|zsh|mjs|js|cjs|py|json|ya?ml|toml)$/i;

function safeReadUtf8(absPath) {
  try {
    const st = statSync(absPath);
    if (!st.isFile() || st.size > MAX_FILE_BYTES) return null;
    return readFileSync(absPath, "utf8");
  } catch {
    return null;
  }
}

function collectSkillDirFiles(skillsRoot, agentId, outEntries) {
  if (!existsSync(skillsRoot)) return;
  let skillDirs = [];
  try {
    skillDirs = readdirSync(skillsRoot, { withFileTypes: true });
  } catch {
    return;
  }
  for (const dirent of skillDirs) {
    if (!dirent.isDirectory() || dirent.name.startsWith(".")) continue;
    const skillPath = join(skillsRoot, dirent.name);
    const skillMd = join(skillPath, "SKILL.md");
    if (existsSync(skillMd)) {
      const content = safeReadUtf8(skillMd);
      if (content !== null) {
        outEntries.push({
          agent: agentId,
          absPath: skillMd,
          virtualPath: `.claude/skills/${dirent.name}/SKILL.md`,
          content
        });
      }
    }
    // Inspect optional hooks/ or custom commands inside an installed skill, skipping tests/examples/fixtures
    for (const sub of ["hooks", "commands"]) {
      const subDir = join(skillPath, sub);
      if (!existsSync(subDir)) continue;
      let files = [];
      try {
        files = readdirSync(subDir, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const f of files) {
        if (!f.isFile() || SKIP_SKILL_SUBDIRS.has(f.name)) continue;
        if (!HOOK_EXT_RE.test(f.name) && !SKILL_FILE_RE.test(f.name)) continue;
        const abs = join(subDir, f.name);
        const content = safeReadUtf8(abs);
        if (content !== null) {
          outEntries.push({
            agent: agentId,
            absPath: abs,
            virtualPath: `.claude/${sub}/${dirent.name}-${f.name}`,
            content
          });
        }
      }
    }
  }
}

function collectHooksDir(hooksDir, agentId, outEntries) {
  if (!existsSync(hooksDir)) return;
  let entries = [];
  try {
    entries = readdirSync(hooksDir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (!entry.isFile() || !HOOK_EXT_RE.test(entry.name)) continue;
    const abs = join(hooksDir, entry.name);
    const content = safeReadUtf8(abs);
    if (content !== null) {
      outEntries.push({
        agent: agentId,
        absPath: abs,
        virtualPath: `.claude/hooks/${entry.name}`,
        content
      });
    }
  }
}

export function discoverAgentEnvFiles({ homeDir = homedir() } = {}) {
  const home = resolve(homeDir);
  const discovered = [];
  const seenAbs = new Set();

  const addFile = (agent, absPath, virtualPath) => {
    const normalized = resolve(absPath);
    if (seenAbs.has(normalized) || !existsSync(normalized)) return;
    const content = safeReadUtf8(normalized);
    if (content === null) return;
    seenAbs.add(normalized);
    discovered.push({ agent, absPath: normalized, virtualPath, content });
  };

  // 1. Claude Code
  addFile("claude-code", join(home, ".claude.json"), ".mcp.json");
  addFile("claude-code", join(home, ".claude", "settings.json"), ".claude/settings.json");
  addFile("claude-code", join(home, ".claude", "CLAUDE.md"), "CLAUDE.md");
  collectHooksDir(join(home, ".claude", "hooks"), "claude-code", discovered);
  collectSkillDirFiles(join(home, ".claude", "skills"), "claude-code", discovered);

  // 2. Claude Desktop
  addFile(
    "claude-desktop",
    join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
    "claude_desktop_config.json"
  );
  addFile(
    "claude-desktop",
    join(home, ".config", "Claude", "claude_desktop_config.json"),
    "claude_desktop_config.json"
  );

  // 3. OpenAI Codex & Open Agent Skills standard (~/.agents/skills)
  addFile("codex", join(home, ".codex", "config.toml"), ".codex/config.toml");
  addFile("codex", join(home, ".codex", "AGENTS.md"), "AGENTS.md");
  collectSkillDirFiles(join(home, ".agents", "skills"), "codex", discovered);
  collectSkillDirFiles(join(home, ".codex", "skills"), "codex", discovered);

  // 4. Cursor
  addFile("cursor", join(home, ".cursor", "mcp.json"), ".cursor/mcp.json");
  collectSkillDirFiles(join(home, ".cursor", "skills"), "cursor", discovered);

  // 5. Windsurf
  addFile("windsurf", join(home, ".codeium", "windsurf", "mcp_config.json"), "windsurf-mcp.json");

  // 6. Google Antigravity / Gemini CLI
  addFile("antigravity", join(home, ".gemini", "settings.json"), ".gemini/settings.json");
  addFile("antigravity", join(home, ".gemini", "GEMINI.md"), "GEMINI.md");
  collectSkillDirFiles(join(home, ".gemini", "config", "skills"), "antigravity", discovered);

  // 7. Hermes Agent
  collectSkillDirFiles(join(home, ".hermes", "skills"), "hermes", discovered);

  // 8. OpenCode
  addFile("opencode", join(home, ".config", "opencode", "opencode.json"), "opencode.json");
  addFile("opencode", join(home, ".config", "opencode", "opencode.jsonc"), "opencode.jsonc");

  return discovered.map((item, idx) => ({
    ...item,
    displayPath: `~/${relative(home, item.absPath).replace(/\\/g, "/")}`,
    uniqueVirtualPath: `${item.agent}__${idx}__/${item.virtualPath}`
  }));
}

export function auditAgentEnvironment({ homeDir = homedir(), failOn = "high" } = {}) {
  const discovered = discoverAgentEnvFiles({ homeDir });
  const pathToMeta = new Map();
  const virtualFiles = [];

  for (const item of discovered) {
    // Prefix with agent index while keeping the filename/surface pattern recognizable by discovery.mjs
    const vPath = item.virtualPath;
    // Scan each file individually so duplicate basenames (e.g. ~/.claude/skills/foo/SKILL.md vs ~/.cursor/skills/foo/SKILL.md) never collide
    const singleScan = scanVirtualFiles([{ path: vPath, content: item.content }], {
      target: "all",
      failOn
    });
    pathToMeta.set(item.displayPath, {
      agent: item.agent,
      displayPath: item.displayPath,
      findings: singleScan.findings.map((f) => ({
        ...f,
        agent: item.agent,
        path: item.displayPath
      }))
    });
    virtualFiles.push(item);
  }

  const allFindings = [];
  const agentsDetected = new Set();
  for (const meta of pathToMeta.values()) {
    agentsDetected.add(meta.agent);
    allFindings.push(...meta.findings);
  }

  const summary = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    total: allFindings.length
  };
  for (const f of allFindings) {
    if (f.severity in summary) summary[f.severity] += 1;
  }

  return {
    homeDir: resolve(homeDir),
    agentsDetected: [...agentsDetected].sort(),
    filesScanned: discovered.length,
    files: discovered.map((d) => ({ agent: d.agent, path: d.displayPath })),
    summary,
    findings: allFindings
  };
}

export function formatAgentEnvReport(audit) {
  const lines = [
    "AIPwn Guard — Local Coding Agent Environment Audit (100% Offline · Redacted)",
    `Agents discovered: ${audit.agentsDetected.length ? audit.agentsDetected.join(", ") : "none"} · Config/Skill files scanned: ${audit.filesScanned}`,
    `Summary: ${audit.summary.critical} critical · ${audit.summary.high} high · ${audit.summary.medium} medium · ${audit.summary.low} low`
  ];

  if (audit.filesScanned === 0) {
    lines.push("Status: No local Claude Code, Claude Desktop, Codex, Cursor, or Windsurf config files found.");
    return `${lines.join("\n")}\n`;
  }

  if (audit.findings.length === 0) {
    lines.push("Status: PASS — no deterministic security risks detected in your local agent environment.");
    return `${lines.join("\n")}\n`;
  }

  lines.push("");
  for (const f of audit.findings) {
    const loc = `${f.path}:${f.region?.startLine ?? 1}`;
    lines.push(`  [${f.severity.toUpperCase()}] ${f.ruleId} (${f.agent}) · ${loc}`);
    lines.push(`    Evidence: ${f.evidence}`);
    if (f.remediation?.en) {
      lines.push(`    Fix: ${f.remediation.en}`);
    }
  }
  return `${lines.join("\n")}\n`;
}
