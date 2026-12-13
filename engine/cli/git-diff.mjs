/**
 * Local Git diff resolver for `aipwn-guard diff` and `aipwn-guard pre-commit`.
 *
 * Resolves modified/added/renamed repository paths relative to `scanRoot` using
 * system `git` (100% offline, zero external dependencies).
 */

import { execFileSync } from "node:child_process";
import { realpathSync } from "node:fs";
import { relative, resolve } from "node:path";
import { normalizePosixPath } from "../core/discovery.mjs";

export function resolveGitDiffPaths(scanRoot, { staged = false, baseRef = "" } = {}) {
  const absScanRoot = realpathSync(resolve(scanRoot));
  const runGit = (args) =>
    execFileSync("git", args, {
      cwd: absScanRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"]
    }).trim();

  let repoRoot;
  try {
    repoRoot = realpathSync(resolve(runGit(["rev-parse", "--show-toplevel"])));
  } catch {
    throw new Error(`Not inside a Git repository: ${absScanRoot}`);
  }

  const rawFiles = new Set();
  const collectLines = (output) => {
    for (const line of String(output || "").split(/\r?\n/)) {
      const trimmed = line.trim();
      if (trimmed) rawFiles.add(trimmed);
    }
  };

  if (staged) {
    collectLines(runGit(["diff", "--cached", "--name-only", "--diff-filter=ACMR"]));
  } else if (baseRef) {
    let ok = false;
    for (const spec of [[`${baseRef}...HEAD`], [baseRef]]) {
      try {
        collectLines(runGit(["diff", "--name-only", "--diff-filter=ACMR", ...spec]));
        ok = true;
        break;
      } catch {
        // try direct diff against ref
      }
    }
    if (!ok) {
      throw new Error(`Unable to compute git diff against base ref "${baseRef}"`);
    }
  } else {
    // Working tree + staged + untracked; if completely clean, inspect HEAD~1..HEAD
    try {
      collectLines(runGit(["diff", "--name-only", "--diff-filter=ACMR"]));
    } catch {}
    try {
      collectLines(runGit(["diff", "--cached", "--name-only", "--diff-filter=ACMR"]));
    } catch {}
    try {
      collectLines(runGit(["ls-files", "--others", "--exclude-standard"]));
    } catch {}

    if (rawFiles.size === 0) {
      try {
        collectLines(runGit(["diff", "--name-only", "--diff-filter=ACMR", "HEAD~1", "HEAD"]));
      } catch {}
    }
  }

  const relPaths = [];
  for (const repoRel of rawFiles) {
    const abs = resolve(repoRoot, repoRel);
    const rel = normalizePosixPath(relative(absScanRoot, abs));
    if (rel && !rel.startsWith("..")) {
      relPaths.push(rel);
    }
  }

  return {
    repoRoot,
    scanRoot: absScanRoot,
    paths: [...new Set(relPaths)].sort()
  };
}
