#!/usr/bin/env node
/**
 * Focused wrapper for Workflow 04 (MCP Security Audit — offline manifest mode).
 * Invokes the bundled offline `aipwn-guard.mjs scan --target mcp`.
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
const hasTarget = args.includes("--target");
const finalArgs = hasTarget ? ["scan", ...args] : ["scan", "--target", "mcp", ...args];
const res = spawnSync(process.execPath, [ENGINE, ...finalArgs], { stdio: "inherit" });
process.exit(res.status ?? 2);
