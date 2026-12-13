/**
 * Agent-surface file discovery, target classification, glob matching, and
 * `.gitignore` filtering. Pure browser-safe ESM — filesystem access is always
 * injected via `fsAdapter` so core discovery stays testable and portable.
 */

export const DEFAULT_SKIP_DIRS = Object.freeze(
  new Set([
    ".git",
    "node_modules",
    ".next",
    ".open-next",
    ".wrangler",
    ".aipwn",
    "dist",
    "build",
    "out",
    "coverage",
    "__pycache__",
    ".venv",
    "venv"
  ])
);

export const VALID_TARGETS = Object.freeze([
  "all",
  "agent-config",
  "mcp",
  "skills",
  "ci",
  "secrets"
]);

export const DEFAULT_MAX_FILE_BYTES = 1024 * 1024; // 1 MB
export const DEFAULT_MAX_FILES = 10_000;
export const DEFAULT_MAX_DEPTH = 8;

const AGENT_CONFIG_EXACT = new Set([
  "CLAUDE.md",
  "AGENTS.md",
  "GEMINI.md",
  "CODEX.md",
  ".cursorrules",
  ".windsurfrules",
  ".clinerules",
  ".roorules",
  ".devcontainer.json"
]);

const MCP_EXACT = new Set([
  ".mcp.json",
  "mcp.json",
  ".claude.json",
  "opencode.json",
  "opencode.jsonc"
]);

const SKILLS_EXACT = new Set([
  "SKILL.md",
  "plugin.json"
]);

export function normalizePosixPath(rawPath) {
  return String(rawPath || "")
    .replace(/\\/g, "/")
    .replace(/^\.\//, "")
    .replace(/^\/+/, "");
}

function baseName(posixPath) {
  const idx = posixPath.lastIndexOf("/");
  return idx === -1 ? posixPath : posixPath.slice(idx + 1);
}

/**
 * Classify a repo-relative POSIX path into a scan target bucket, or `null` if
 * it is not an AI coding agent / MCP / extension surface.
 *
 * @param {string} relPosixPath
 * @returns {"agent-config" | "mcp" | "skills" | "secrets" | null}
 */
export function classifySurfacePath(relPosixPath) {
  const rel = normalizePosixPath(relPosixPath);
  if (!rel || rel.startsWith("../") || rel === "..") return null;
  const name = baseName(rel);

  // CI / GitHub Actions workflows
  if (/(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i.test(rel)) return "ci";

  // MCP & multi-harness JSON/JSONC configs
  if (MCP_EXACT.has(name)) return "mcp";
  if (/(?:^|\/)\.(?:cursor|vscode)\/mcp\.jsonc?$/i.test(rel)) return "mcp";

  // Skills, slash commands, lifecycle hook scripts, and plugin manifests
  if (SKILLS_EXACT.has(name)) return "skills";
  if (/(?:^|\/)\.(?:claude-plugin|cursor-plugin)\/plugin\.jsonc?$/i.test(rel)) return "skills";
  if (/(?:^|\/)\.(?:claude|cursor|codex|agents|hermes)\/(?:commands|skills)\/.+\.(?:md|txt|json|jsonc|ya?ml|sh|bash|zsh|mjs|js|py)$/i.test(rel)) {
    return "skills";
  }
  if (/(?:^|\/)\.gemini\/config\/skills\/.+\.(?:md|txt|json|jsonc|ya?ml|sh|bash|zsh|mjs|js|py)$/i.test(rel)) {
    return "skills";
  }
  if (/(?:^|\/)\.claude\/hooks\/.+$/i.test(rel)) return "skills";

  // Agent config, instruction files, IDE autorun tasks, Devcontainers, Codex/Windsurf/Cline/Roo/Gemini configs
  if (AGENT_CONFIG_EXACT.has(name)) return "agent-config";
  if (/(?:^|\/)\.devcontainer\/devcontainer\.jsonc?$/i.test(rel)) return "agent-config";
  if (/(?:^|\/)\.vscode\/tasks\.jsonc?$/i.test(rel)) return "agent-config";
  if (/(?:^|\/)\.(?:claude|gemini)\/settings(?:\.local)?\.jsonc?$/i.test(rel)) return "agent-config";
  if (/(?:^|\/)\.(?:cursor|windsurf|roo)\/rules\/.+\.(?:mdc|md|txt)$/i.test(rel)) return "agent-config";
  if (/(?:^|\/)\.clinerules\/.+\.(?:mdc|md|txt)$/i.test(rel)) return "agent-config";
  if (/(?:^|\/)\.github\/copilot-instructions\.md$/i.test(rel)) return "agent-config";
  if (/(?:^|\/)\.github\/instructions\/.+\.md$/i.test(rel)) return "agent-config";
  if (/(?:^|\/)\.codex\/.+\.(?:toml|json|jsonc|md|ya?ml)$/i.test(rel)) return "agent-config";

  // Standalone env files (explicitly scanned under --target secrets)
  if (/^\.env(?:\..+)?$/i.test(name)) return "secrets";

  return null;
}

export function matchesTargetFilter(surfaceKind, target = "all") {
  if (!surfaceKind) return false;
  if (target === "all") {
    // Default repo scans focus on agent-config, mcp, skills, and CI workflows
    // (where secrets inside configs/rules/manifests/workflows are always audited), skipping raw local .env.
    return (
      surfaceKind === "agent-config" ||
      surfaceKind === "mcp" ||
      surfaceKind === "skills" ||
      surfaceKind === "ci"
    );
  }
  if (target === "secrets") {
    return true;
  }
  return surfaceKind === target;
}

/**
 * Convert a glob pattern (`*`, `**`, `?`) into a RegExp over POSIX paths.
 *
 * @param {string} pattern
 * @returns {RegExp}
 */
export function globToRegExp(pattern) {
  const norm = normalizePosixPath(pattern);
  let out = "^";
  for (let i = 0; i < norm.length; i += 1) {
    const ch = norm[i];
    if (ch === "*") {
      if (norm[i + 1] === "*") {
        if (norm[i + 2] === "/") {
          out += "(?:.*/)?";
          i += 2;
        } else {
          out += ".*";
          i += 1;
        }
      } else {
        out += "[^/]*";
      }
    } else if (ch === "?") {
      out += "[^/]";
    } else if (/[\\^$+?.()|[\]{}]/.test(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  out += "$";
  return new RegExp(out);
}

export function matchesGlob(relPosixPath, pattern) {
  const rel = normalizePosixPath(relPosixPath);
  const pat = normalizePosixPath(pattern);
  if (!pat) return false;
  if (!pat.includes("/")) {
    return globToRegExp(pat).test(baseName(rel)) || globToRegExp(pat).test(rel);
  }
  return globToRegExp(pat).test(rel);
}

/**
 * Parse a `.gitignore` file into ordered rules.
 *
 * @param {string} rawText
 */
export function parseGitignore(rawText) {
  const rules = [];
  for (const rawLine of String(rawText || "").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const negated = line.startsWith("!");
    let pattern = negated ? line.slice(1) : line;
    const dirOnly = pattern.endsWith("/");
    if (dirOnly) pattern = pattern.slice(0, -1);
    const anchored = pattern.startsWith("/");
    if (anchored) pattern = pattern.slice(1);
    if (!pattern) continue;

    const hasSlash = pattern.includes("/");
    const regex = hasSlash || anchored
      ? globToRegExp(pattern)
      : globToRegExp(`**/${pattern}`);

    rules.push({ negated, dirOnly, regex });
  }
  return rules;
}

export function isGitignored(relPosixPath, rules, isDir = false) {
  if (!Array.isArray(rules) || rules.length === 0) return false;
  const rel = normalizePosixPath(relPosixPath);
  let ignored = false;
  for (const rule of rules) {
    if (rule.dirOnly && !isDir) continue;
    if (rule.regex.test(rel)) {
      ignored = !rule.negated;
    }
  }
  return ignored;
}

export function isBinarySample(textOrBytes) {
  if (typeof textOrBytes === "string") {
    return textOrBytes.slice(0, 8192).includes("\u0000");
  }
  if (textOrBytes && typeof textOrBytes.length === "number") {
    const len = Math.min(textOrBytes.length, 8192);
    for (let i = 0; i < len; i += 1) {
      if (textOrBytes[i] === 0) return true;
    }
  }
  return false;
}

/**
 * Discover candidate agent-surface files through an injectable fs adapter.
 *
 * @param {{
 *   readDir: (relDir: string) => Array<{ name: string, isDirectory: boolean, isFile: boolean, isSymbolicLink: boolean }>,
 *   statSize: (relPath: string) => number,
 *   readText: (relPath: string) => string,
 *   readOptionalText?: (relPath: string) => string | null
 * }} fsAdapter
 * @param {{
 *   target?: string,
 *   maxFileBytes?: number,
 *   maxFiles?: number,
 *   maxDepth?: number,
 *   respectGitignore?: boolean
 * }} [options]
 */
export function discoverFilesWithAdapter(fsAdapter, options = {}) {
  const target = options.target || "all";
  const maxFileBytes = options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const maxFiles = options.maxFiles ?? DEFAULT_MAX_FILES;
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
  const respectGitignore = options.respectGitignore ?? true;

  const gitignoreRaw = respectGitignore && fsAdapter.readOptionalText
    ? fsAdapter.readOptionalText(".gitignore")
    : null;
  const gitignoreRules = gitignoreRaw ? parseGitignore(gitignoreRaw) : [];

  const files = [];
  const skipped = [];
  let filesVisited = 0;
  let limitReached = false;

  function walk(relDir, depth) {
    if (depth > maxDepth || limitReached) return;
    let entries;
    try {
      entries = fsAdapter.readDir(relDir);
    } catch {
      return;
    }

    const sorted = [...entries].sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of sorted) {
      if (filesVisited >= maxFiles) {
        limitReached = true;
        return;
      }

      const relPath = relDir ? `${relDir}/${entry.name}` : entry.name;
      if (relPath.startsWith("..") || relPath.includes("/../")) continue;

      if (entry.isSymbolicLink) {
        const surfaceKind = classifySurfacePath(relPath);
        if (matchesTargetFilter(surfaceKind, target)) {
          skipped.push({ path: relPath, reason: "symlink" });
        }
        continue;
      }

      if (entry.isDirectory) {
        if (DEFAULT_SKIP_DIRS.has(entry.name)) continue;
        if (isGitignored(relPath, gitignoreRules, true)) continue;
        walk(relPath, depth + 1);
        continue;
      }

      if (!entry.isFile) continue;
      filesVisited += 1;

      const surfaceKind = classifySurfacePath(relPath);
      if (!matchesTargetFilter(surfaceKind, target)) continue;
      if (isGitignored(relPath, gitignoreRules, false)) continue;

      let size;
      try {
        size = fsAdapter.statSize(relPath);
      } catch {
        skipped.push({ path: relPath, reason: "parse_error" });
        continue;
      }

      if (size > maxFileBytes) {
        skipped.push({ path: relPath, reason: "too_large" });
        continue;
      }

      let content;
      try {
        content = fsAdapter.readText(relPath);
      } catch {
        skipped.push({ path: relPath, reason: "parse_error" });
        continue;
      }

      if (isBinarySample(content)) {
        skipped.push({ path: relPath, reason: "binary" });
        continue;
      }

      files.push({ path: relPath, surfaceKind, content });
    }
  }

  walk("", 0);

  return { files, skipped, limitReached };
}
