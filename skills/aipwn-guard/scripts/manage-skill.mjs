#!/usr/bin/env node
/**
 * AIPwn Guard Skill Manager — Offline Install, SHA-256 Verify, Upgrade & Uninstall.
 *
 * Manages `aipwn-guard` Agent Skill installations across supported coding agents
 * without requiring npm or unverified remote scripts:
 *   - Claude Code: ~/.claude/skills/aipwn-guard  (or <cwd>/.claude/skills/aipwn-guard)
 *   - OpenAI Codex: ~/.codex/skills/aipwn-guard  (or <cwd>/.codex/skills/aipwn-guard)
 *   - Cursor:       ~/.cursor/skills/aipwn-guard (or <cwd>/.cursor/skills/aipwn-guard)
 *
 * Commands:
 *   manage-skill.mjs install   --agent claude|codex|cursor|all [--scope user|project] [--home <dir>] [--cwd <dir>]
 *   manage-skill.mjs upgrade   --agent claude|codex|cursor|all [--scope user|project] [--home <dir>] [--cwd <dir>]
 *   manage-skill.mjs verify    [--dir <skill-dir> | --agent claude|codex|cursor] [--scope user|project] [--home <dir>] [--cwd <dir>]
 *   manage-skill.mjs uninstall --agent claude|codex|cursor|all [--scope user|project] [--home <dir>] [--cwd <dir>]
 */
import { createHash } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const SOURCE_SKILL_DIR = resolve(HERE, "..");
const AGENT_ROOT_MAP = {
  claude: ".claude",
  codex: ".codex",
  cursor: ".cursor"
};

export function sha256File(absPath) {
  return createHash("sha256").update(readFileSync(absPath)).digest("hex");
}

export function resolveInstallDir(agent, { scope = "user", homeDir = homedir(), cwd = process.cwd() } = {}) {
  const dotDir = AGENT_ROOT_MAP[agent];
  if (!dotDir) {
    throw new Error(`Unsupported agent "${agent}". Expected one of: claude, codex, cursor, all`);
  }
  const base = scope === "project" ? resolve(cwd) : resolve(homeDir);
  return join(base, dotDir, "skills", "aipwn-guard");
}

export function verifySkillDirectory(skillDir) {
  const absDir = resolve(skillDir);
  const manifestPath = join(absDir, "manifest.json");
  if (!existsSync(manifestPath)) {
    return { valid: false, skillDir: absDir, errors: [`Missing manifest.json in ${absDir}`] };
  }
  let manifest;
  try {
    manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  } catch (err) {
    return { valid: false, skillDir: absDir, errors: [`Invalid manifest.json: ${err.message}`] };
  }

  const errors = [];
  const files = manifest.files || {};
  const entries = Object.entries(files);
  if (entries.length === 0) {
    errors.push("manifest.json declares 0 files");
  }
  for (const [relPath, expectedHash] of entries) {
    if (relPath.includes("..") || relPath.startsWith("/")) {
      errors.push(`Unsafe relative path in manifest: ${relPath}`);
      continue;
    }
    const target = join(absDir, relPath);
    if (!existsSync(target)) {
      errors.push(`Missing file: ${relPath}`);
      continue;
    }
    const actualHash = sha256File(target);
    if (actualHash !== expectedHash) {
      errors.push(`SHA-256 mismatch for ${relPath}: expected ${expectedHash.slice(0, 12)}…, got ${actualHash.slice(0, 12)}…`);
    }
  }

  return {
    valid: errors.length === 0,
    skillDir: absDir,
    skillVersion: manifest.skillVersion || null,
    rulesVersion: manifest.rulesVersion || null,
    filesChecked: entries.length,
    errors
  };
}

export function installSkillPackage(targetDir, { sourceDir = SOURCE_SKILL_DIR } = {}) {
  const srcCheck = verifySkillDirectory(sourceDir);
  if (!srcCheck.valid) {
    throw new Error(`Source skill package failed integrity verification:\n - ${srcCheck.errors.join("\n - ")}`);
  }

  const manifest = JSON.parse(readFileSync(join(sourceDir, "manifest.json"), "utf8"));
  const destDir = resolve(targetDir);
  mkdirSync(destDir, { recursive: true });

  const filesToCopy = ["manifest.json", "SHA256SUMS", ...Object.keys(manifest.files || {})];
  for (const rel of filesToCopy) {
    const src = join(sourceDir, rel);
    const dst = join(destDir, rel);
    if (!existsSync(src)) continue;
    mkdirSync(dirname(dst), { recursive: true });
    copyFileSync(src, dst);
    if (rel.startsWith("scripts/") && rel.endsWith(".mjs")) {
      chmodSync(dst, 0o755);
    }
  }

  const destCheck = verifySkillDirectory(destDir);
  if (!destCheck.valid) {
    throw new Error(`Installed skill failed post-install verification:\n - ${destCheck.errors.join("\n - ")}`);
  }
  return destCheck;
}

export function uninstallSkillPackage(targetDir) {
  const absDir = resolve(targetDir);
  if (!existsSync(absDir)) {
    return { removed: false, skillDir: absDir };
  }
  rmSync(absDir, { recursive: true, force: true });
  return { removed: true, skillDir: absDir };
}

function parseArgs(argv) {
  const opts = {
    command: "",
    agent: "claude",
    scope: "user",
    homeDir: homedir(),
    cwd: process.cwd(),
    dir: null,
    json: false
  };
  const pos = [];
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--agent" && argv[i + 1]) opts.agent = argv[++i];
    else if (a === "--scope" && argv[i + 1]) opts.scope = argv[++i];
    else if (a === "--home" && argv[i + 1]) opts.homeDir = argv[++i];
    else if (a === "--cwd" && argv[i + 1]) opts.cwd = argv[++i];
    else if (a === "--dir" && argv[i + 1]) opts.dir = argv[++i];
    else if (a === "--json") opts.json = true;
    else if (!a.startsWith("-")) pos.push(a);
  }
  opts.command = pos[0] || "help";
  return opts;
}

const isMain = process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const opts = parseArgs(process.argv.slice(2));
  const agents = opts.agent === "all" ? ["claude", "codex", "cursor"] : [opts.agent];

  try {
    if (opts.command === "install" || opts.command === "upgrade") {
      const results = agents.map((ag) => {
        const dest = opts.dir ? resolve(opts.dir) : resolveInstallDir(ag, opts);
        return { agent: ag, ...installSkillPackage(dest) };
      });
      if (opts.json) process.stdout.write(`${JSON.stringify(results, null, 2)}\n`);
      else {
        for (const r of results) {
          process.stdout.write(
            `[aipwn-guard] ${opts.command === "upgrade" ? "Upgraded" : "Installed"} v${r.skillVersion} (${r.rulesVersion}) for ${r.agent} -> ${r.skillDir} (${r.filesChecked} files SHA-256 verified)\n`
          );
        }
      }
      process.exit(0);
    }

    if (opts.command === "verify") {
      const targets = opts.dir
        ? [{ agent: "custom", dir: resolve(opts.dir) }]
        : agents.map((ag) => ({ agent: ag, dir: resolveInstallDir(ag, opts) }));
      const results = targets.map((t) => ({ agent: t.agent, ...verifySkillDirectory(t.dir) }));
      const allValid = results.every((r) => r.valid);
      if (opts.json) process.stdout.write(`${JSON.stringify(results, null, 2)}\n`);
      else {
        for (const r of results) {
          if (r.valid) {
            process.stdout.write(`[OK] ${r.agent}: v${r.skillVersion} (${r.filesChecked} files SHA-256 verified) at ${r.skillDir}\n`);
          } else {
            process.stderr.write(`[FAIL] ${r.agent}: ${r.errors.join("; ")}\n`);
          }
        }
      }
      process.exit(allValid ? 0 : 1);
    }

    if (opts.command === "uninstall") {
      const results = agents.map((ag) => {
        const dest = opts.dir ? resolve(opts.dir) : resolveInstallDir(ag, opts);
        return { agent: ag, ...uninstallSkillPackage(dest) };
      });
      if (opts.json) process.stdout.write(`${JSON.stringify(results, null, 2)}\n`);
      else {
        for (const r of results) {
          process.stdout.write(
            r.removed
              ? `[aipwn-guard] Uninstalled ${r.agent} skill from ${r.skillDir}\n`
              : `[aipwn-guard] No ${r.agent} skill installed at ${r.skillDir}\n`
          );
        }
      }
      process.exit(0);
    }

    process.stdout.write(
      `Usage: manage-skill.mjs <install|upgrade|verify|uninstall> [--agent claude|codex|cursor|all] [--scope user|project] [--dir <path>]\n`
    );
  } catch (err) {
    process.stderr.write(`[aipwn-guard] ${err.message}\n`);
    process.exit(2);
  }
}
