/**
 * Idempotent Claude Code `PreToolUse` hook installer and uninstaller.
 *
 * Preserves existing user settings and hooks while inserting, updating, or
 * removing the AIPwn Runtime Guard entry cleanly.
 */

import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";

const GUARD_COMMAND_MARKER = /\baipwn-guard\b/;

export function resolveClaudeSettingsPath({ scope = "user", cwd = process.cwd(), homeDir = homedir() } = {}) {
  if (scope === "project") {
    return join(cwd, ".claude", "settings.local.json");
  }
  return join(homeDir, ".claude", "settings.json");
}

function readSettingsFile(settingsPath) {
  if (!existsSync(settingsPath)) return {};
  const raw = readFileSync(settingsPath, "utf8").trim();
  if (!raw) return {};
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Refusing to overwrite invalid JSON in ${settingsPath}: ${err.message}`);
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Expected top-level JSON object in ${settingsPath}`);
  }
  return parsed;
}

function isAipwnGuardHookItem(hookItem) {
  return Boolean(hookItem && typeof hookItem.command === "string" && GUARD_COMMAND_MARKER.test(hookItem.command));
}

function stripGuardFromPreToolUse(entries) {
  if (!Array.isArray(entries)) return [];
  const remaining = [];
  for (const entry of entries) {
    if (!entry || typeof entry !== "object") {
      remaining.push(entry);
      continue;
    }
    if (!Array.isArray(entry.hooks)) {
      remaining.push(entry);
      continue;
    }
    const filteredHooks = entry.hooks.filter((item) => !isAipwnGuardHookItem(item));
    if (filteredHooks.length > 0) {
      remaining.push({ ...entry, hooks: filteredHooks });
    }
  }
  return remaining;
}

export function buildClaudeHookCommand({ scriptPath, askOnReview = false }) {
  const parts = ["node", JSON.stringify(scriptPath), "hook", "--claude-code"];
  if (askOnReview) parts.push("--ask-on-review");
  return parts.join(" ");
}

export function installClaudeCodeHook({
  scriptPath,
  scope = "user",
  cwd = process.cwd(),
  homeDir = homedir(),
  askOnReview = false,
  dryRun = false,
} = {}) {
  if (!scriptPath) throw new Error("scriptPath is required to install Claude Code hook");
  const settingsPath = resolveClaudeSettingsPath({ scope, cwd, homeDir });
  const settings = readSettingsFile(settingsPath);

  const hooks = settings.hooks && typeof settings.hooks === "object" && !Array.isArray(settings.hooks)
    ? { ...settings.hooks }
    : {};
  const existingPreToolUse = stripGuardFromPreToolUse(hooks.PreToolUse);
  const command = buildClaudeHookCommand({ scriptPath, askOnReview });

  hooks.PreToolUse = [
    ...existingPreToolUse,
    {
      matcher: "*",
      hooks: [{ type: "command", command }],
    },
  ];

  const updated = { ...settings, hooks };
  if (!dryRun) {
    mkdirSync(dirname(settingsPath), { recursive: true });
    writeFileSync(settingsPath, `${JSON.stringify(updated, null, 2)}\n`, "utf8");
  }

  return { settingsPath, command, updated, dryRun };
}

export function uninstallClaudeCodeHook({
  scope = "user",
  cwd = process.cwd(),
  homeDir = homedir(),
  dryRun = false,
} = {}) {
  const settingsPath = resolveClaudeSettingsPath({ scope, cwd, homeDir });
  if (!existsSync(settingsPath)) {
    return { settingsPath, removed: false, dryRun };
  }

  const settings = readSettingsFile(settingsPath);
  const prevEntries = settings?.hooks?.PreToolUse;
  if (!Array.isArray(prevEntries)) {
    return { settingsPath, removed: false, dryRun };
  }

  const nextEntries = stripGuardFromPreToolUse(prevEntries);
  const removed = JSON.stringify(nextEntries) !== JSON.stringify(prevEntries);
  if (!removed) {
    return { settingsPath, removed: false, dryRun };
  }

  const nextHooks = { ...settings.hooks };
  if (nextEntries.length > 0) {
    nextHooks.PreToolUse = nextEntries;
  } else {
    delete nextHooks.PreToolUse;
  }

  const updated = { ...settings };
  if (Object.keys(nextHooks).length > 0) {
    updated.hooks = nextHooks;
  } else {
    delete updated.hooks;
  }

  if (!dryRun) {
    writeFileSync(settingsPath, `${JSON.stringify(updated, null, 2)}\n`, "utf8");
  }

  return { settingsPath, removed: true, updated, dryRun };
}

const GIT_HOOK_START = "# >>> aipwn-guard pre-commit >>>";
const GIT_HOOK_END = "# <<< aipwn-guard pre-commit <<<";

function resolveGitHooksDir(cwd) {
  const dotGit = join(resolve(cwd), ".git");
  if (!existsSync(dotGit)) {
    throw new Error(`No .git directory found at ${resolve(cwd)}`);
  }
  const st = statSync(dotGit);
  if (st.isDirectory()) {
    return join(dotGit, "hooks");
  }
  const ptr = readFileSync(dotGit, "utf8").trim();
  const match = ptr.match(/^gitdir:\s*(.+)$/i);
  if (!match) {
    throw new Error(`Unrecognized .git file format at ${dotGit}`);
  }
  return join(resolve(cwd, match[1].trim()), "hooks");
}

function stripGitHookBlock(text) {
  const escapedStart = GIT_HOOK_START.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const escapedEnd = GIT_HOOK_END.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`\\n?${escapedStart}[\\s\\S]*?${escapedEnd}\\n?`, "g");
  return String(text || "").replace(re, "\n");
}

export function installGitPreCommitHook({
  scriptPath,
  cwd = process.cwd(),
  dryRun = false
} = {}) {
  if (!scriptPath) throw new Error("scriptPath is required to install Git pre-commit hook");
  const hooksDir = resolveGitHooksDir(cwd);
  const hookPath = join(hooksDir, "pre-commit");
  const existing = existsSync(hookPath) ? readFileSync(hookPath, "utf8") : "#!/usr/bin/env sh\nset -e\n";
  const cleaned = stripGitHookBlock(existing).trimEnd();
  const command = `node ${JSON.stringify(resolve(scriptPath))} pre-commit`;
  const block = `\n${GIT_HOOK_START}\n${command}\n${GIT_HOOK_END}\n`;
  const nextContent = `${cleaned}\n${block}`;

  if (!dryRun) {
    mkdirSync(hooksDir, { recursive: true });
    writeFileSync(hookPath, nextContent, "utf8");
    chmodSync(hookPath, 0o755);
  }

  return { hookPath, command, dryRun };
}

export function uninstallGitPreCommitHook({
  cwd = process.cwd(),
  dryRun = false
} = {}) {
  const hooksDir = resolveGitHooksDir(cwd);
  const hookPath = join(hooksDir, "pre-commit");
  if (!existsSync(hookPath)) {
    return { hookPath, removed: false, dryRun };
  }
  const existing = readFileSync(hookPath, "utf8");
  if (!existing.includes(GIT_HOOK_START)) {
    return { hookPath, removed: false, dryRun };
  }

  const remaining = stripGitHookBlock(existing);
  const meaningfulLines = remaining
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#!") && l !== "set -e");

  if (!dryRun) {
    if (meaningfulLines.length === 0) {
      rmSync(hookPath, { force: true });
    } else {
      writeFileSync(hookPath, `${remaining.trimEnd()}\n`, "utf8");
      chmodSync(hookPath, 0o755);
    }
  }

  return { hookPath, removed: true, dryRun };
}
