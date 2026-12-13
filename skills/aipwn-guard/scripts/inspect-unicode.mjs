#!/usr/bin/env node
/**
 * Workflow 02 helper: Invisible Unicode & Bidirectional Control Inspector.
 *
 * Inspects one or more local files offline for zero-width, invisible joiner,
 * and bidirectional override characters (U+200B, U+202E RLO, U+2066 LRI, etc.)
 * and renders revealed logical-order lines without altering files.
 *
 * Exit codes: 0 clean, 1 invisible/bidi characters found, 2 usage/read error.
 */
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

const INVISIBLE_MAP = {
  0x061c: "ALM",
  0x200b: "ZWSP",
  0x200c: "ZWNJ",
  0x200d: "ZWJ",
  0x200e: "LRM",
  0x200f: "RLM",
  0x202a: "LRE",
  0x202b: "RLE",
  0x202c: "PDF",
  0x202d: "LRO",
  0x202e: "RLO",
  0x2060: "WJ",
  0x2066: "LRI",
  0x2067: "RLI",
  0x2068: "FSI",
  0x2069: "PDI",
  0xfeff: "BOM"
};

const BIDI_CODES = new Set([0x061c, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069]);

export function inspectUnicodeText(text) {
  const lines = String(text || "").split(/\r?\n/);
  const hits = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const chars = [];
    let revealed = "";
    let hasBidi = false;
    for (const ch of line) {
      const cp = ch.codePointAt(0);
      if (INVISIBLE_MAP[cp]) {
        const badge = `U+${cp.toString(16).toUpperCase().padStart(4, "0")} ${INVISIBLE_MAP[cp]}`;
        chars.push(badge);
        if (BIDI_CODES.has(cp)) hasBidi = true;
        revealed += `[${badge}]`;
      } else {
        revealed += ch;
      }
    }
    if (chars.length > 0) {
      hits.push({ line: i + 1, count: chars.length, hasBidi, chars, revealed: revealed.slice(0, 240) });
    }
  }
  return {
    totalChars: hits.reduce((sum, h) => sum + h.count, 0),
    hasBidi: hits.some((h) => h.hasBidi),
    hits
  };
}

const isMain = process.argv[1] && resolve(process.argv[1]) === resolve(new URL(import.meta.url).pathname);
if (isMain) {
  const rawArgs = process.argv.slice(2);
  const jsonMode = rawArgs.includes("--json");
  const files = rawArgs.filter((a) => !a.startsWith("-"));
  if (files.length === 0) {
    process.stderr.write("Usage: inspect-unicode.mjs <file...> [--json]\n");
    process.exit(2);
  }

  const report = [];
  let anyFound = false;

  for (const rel of files) {
    const abs = resolve(rel);
    if (!existsSync(abs)) {
      process.stderr.write(`Error: file not found: ${abs}\n`);
      process.exit(2);
    }
    const res = inspectUnicodeText(readFileSync(abs, "utf8"));
    if (res.totalChars > 0) anyFound = true;
    report.push({ file: rel, ...res });
  }

  if (jsonMode) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    for (const item of report) {
      if (item.totalChars === 0) {
        process.stdout.write(`[CLEAN] ${item.file} — 0 invisible/bidi control characters\n`);
      } else {
        process.stdout.write(
          `[FOUND] ${item.file} — ${item.totalChars} control char(s)${item.hasBidi ? " (BIDI OVERRIDE PRESENT)" : ""}\n`
        );
        for (const h of item.hits) {
          process.stdout.write(`  Line ${h.line}: ${h.revealed}\n`);
        }
      }
    }
  }

  process.exit(anyFound ? 1 : 0);
}
