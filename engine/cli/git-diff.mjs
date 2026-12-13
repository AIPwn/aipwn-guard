/**
 * Local Git diff resolver for `aipwn-guard diff` and `aipwn-guard pre-commit`.
 *
 * Uses `git rev-parse --show-prefix` so path resolution stays 100% inside Git's
 * own POSIX path space—immune to macOS `/var` -> `/private/var` symlinks and
 * Windows `RUNNER~1` 8.3 short-name / drive-letter case differences.
 */

import { execFileSync } from "node:child_process";
import { resolve } from "node:path";
import { normalizePosixPath } from "../core/discovery.mjs";

export function resolveGitDiffPaths(scanRoot, { staged = false, baseRef = "" } = {}) {
  const absScanRoot = resolve(scanRoot);
  const runGit = (args) =>
    execFileSync("git", args, {
      cwd: absScanRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"]
    });

  let prefixRaw;
  try {
    prefixRaw = runGit(["rev-parse", "--show-prefix"]).trim();
  } catch {
    throw new Error(`Not inside a Git repository: ${absScanRoot}`);
  }
  const prefix = prefixRaw ? `${normalizePosixPath(prefixRaw).replace(/\/+$/, "")}/` : "";

  const rawFiles = new Set();
  const collectLines = (output) => {
    for (const line of String(output || "").split(/\r?\n/)) {
      const trimmed = normalizePosixPath(line.trim());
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
    if (!prefix) {
      relPaths.push(repoRel);
    } else if (repoRel.startsWith(prefix)) {
      const sub = repoRel.slice(prefix.length);
      if (sub) relPaths.push(sub);
    }
  }

  return {
    scanRoot: absScanRoot,
    paths: [...new Set(relPaths)].sort()
  };
}
