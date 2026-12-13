#!/usr/bin/env node
/**
 * Focused wrapper for Local Coding Agent Environment Audit (`audit-env`).
 * Audits installed Claude Code, Claude Desktop, Codex, Cursor, and Windsurf
 * configs, hooks, and skills 100% offline with zero uploads.
 */
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ENGINE = join(HERE, "aipwn-guard.mjs");

if (!existsSync(ENGINE)) {
  process.stderr.write(`[aipwn-guard] Missing bundled engine: ${ENGINE}. Never download replacements automatically.\n`);
  process.exit(2);
}

const args = process.argv.slice(2);
const res = spawnSync(process.execPath, [ENGINE, "audit-env", ...args], { stdio: "inherit" });
process.exit(res.status ?? 2);
