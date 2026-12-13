/**
 * Node.js filesystem adapter for `@aipwn/guard-core` V2 workspace scanning.
 *
 * Bridges local repository directories, single files, `.aipwn/baseline.json`,
 * and `.aipwn/ignore.yml` into `scanWithAdapter` / `scanVirtualFiles`.
 */

import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { classifySurfacePath } from "../core/discovery.mjs";
import {
  createBaseline,
  GuardConfigError,
  parseBaselineJson,
  parseIgnoreYaml
} from "../core/policy.mjs";
import { scanVirtualFiles, scanWithAdapter } from "../core/scan.mjs";
import { GUARD_VERSION } from "./adapters.mjs";

export function createNodeFsAdapter(absRoot) {
  function safeResolve(relPath) {
    const full = relPath ? resolve(absRoot, relPath) : absRoot;
    if (full !== absRoot && !full.startsWith(`${absRoot}/`) && !full.startsWith(`${absRoot}\\`)) {
      throw new Error(`Path escapes scan root: ${relPath}`);
    }
    return full;
  }

  return {
    readDir(relDir) {
      const target = safeResolve(relDir);
      return readdirSync(target, { withFileTypes: true }).map((entry) => ({
        name: entry.name,
        isDirectory: entry.isDirectory(),
        isFile: entry.isFile(),
        isSymbolicLink: entry.isSymbolicLink()
      }));
    },
    statSize(relPath) {
      return statSync(safeResolve(relPath)).size;
    },
    readText(relPath) {
      return readFileSync(safeResolve(relPath), "utf8");
    },
    readOptionalText(relPath) {
      const target = safeResolve(relPath);
      if (!existsSync(target)) return null;
      try {
        return readFileSync(target, "utf8");
      } catch {
        return null;
      }
    }
  };
}

function readPolicyFiles(absRoot, { baselinePath, ignorePath, skipBaseline = false } = {}) {
  let baseline = null;
  let ignoreEntries = [];

  if (!skipBaseline) {
    const resolvedBaseline = baselinePath
      ? resolve(baselinePath)
      : join(absRoot, ".aipwn", "baseline.json");

    if (baselinePath && !existsSync(resolvedBaseline)) {
      throw new GuardConfigError(`Baseline file not found: ${resolvedBaseline}`);
    }
    if (existsSync(resolvedBaseline)) {
      baseline = parseBaselineJson(readFileSync(resolvedBaseline, "utf8"));
    }
  }

  const resolvedIgnore = ignorePath
    ? resolve(ignorePath)
    : join(absRoot, ".aipwn", "ignore.yml");

  if (ignorePath && !existsSync(resolvedIgnore)) {
    throw new GuardConfigError(`Ignore file not found: ${resolvedIgnore}`);
  }
  if (existsSync(resolvedIgnore)) {
    ignoreEntries = parseIgnoreYaml(readFileSync(resolvedIgnore, "utf8"));
  }

  return { baseline, ignoreEntries };
}

/**
 * Scan a directory or single file on disk and return a canonical V2 `ScanResult`.
 */
export function scanWorkspacePath(targetPath, options = {}) {
  const absTarget = resolve(targetPath);
  if (!existsSync(absTarget)) {
    throw new GuardConfigError(`Scan target not found: ${absTarget}`);
  }

  const st = statSync(absTarget);
  const absRoot = st.isDirectory() ? absTarget : dirname(absTarget);
  const { baseline, ignoreEntries } = readPolicyFiles(absRoot, {
    baselinePath: options.baselinePath,
    ignorePath: options.ignorePath,
    skipBaseline: Boolean(options.updateBaseline)
  });

  const sharedOpts = {
    guardVersion: options.guardVersion || GUARD_VERSION,
    commitSha: options.commitSha || process.env.GITHUB_SHA || null,
    target: options.target || "all",
    baseline,
    ignoreEntries,
    now: options.now || new Date()
  };

  let result;
  if (st.isFile()) {
    const relName = basename(absTarget);
    const surfaceKind = classifySurfacePath(relName) || (relName.endsWith(".json") ? "mcp" : "agent-config");
    const content = readFileSync(absTarget, "utf8");
    result = scanVirtualFiles([{ path: relName, surfaceKind, content }], sharedOpts);
  } else {
    const adapter = createNodeFsAdapter(absRoot);
    result = scanWithAdapter(adapter, {
      ...sharedOpts,
      onlyPaths: options.onlyPaths,
      maxFileBytes: options.maxFileBytes,
      maxFiles: options.maxFiles,
      maxDepth: options.maxDepth,
      respectGitignore: options.respectGitignore
    });
  }

  if (options.updateBaseline) {
    const outPath = options.baselinePath
      ? resolve(options.baselinePath)
      : join(absRoot, ".aipwn", "baseline.json");
    const baselineObj = createBaseline(result, { now: sharedOpts.now });
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, `${JSON.stringify(baselineObj, null, 2)}\n`, "utf8");
    result.baselineWritten = outPath;
  }

  return result;
}
