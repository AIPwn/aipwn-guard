#!/usr/bin/env node
/**
 * Focused wrapper for Workflow 08 (Security Verification — before vs. after).
 * Invokes `aipwn-guard.mjs verify --before <prev.json> [path]`.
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
const res = spawnSync(process.execPath, [ENGINE, "verify", ...args], { stdio: "inherit" });
process.exit(res.status ?? 2);
