/**
 * CLI entrypoint for AIPwn Guard (`scan`, `diff`, `fix`, `pre-commit`, `verify`,
 * `audit-env`, `init-ci`, `hook`, `install`, `uninstall`, `scan-mcp`, `scan-repo`, `check`).
 * Runs 100% locally offline with zero network dependencies.
 */

import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, relative, resolve } from "node:path";
import { DETERMINISTIC_RULE_COUNT, RULES_VERSION } from "../core/deterministic-rules.mjs";
import { discoverFilesWithAdapter, VALID_TARGETS } from "../core/discovery.mjs";
import { fixFileContent } from "../core/fixer.mjs";
import { evaluateExitCode, GuardConfigError, VALID_FAIL_ON } from "../core/policy.mjs";
import { formatHtmlReport } from "../core/report/html.mjs";
import { formatJsonReport } from "../core/report/json.mjs";
import { formatMarkdownReport } from "../core/report/markdown.mjs";
import { formatSarifReport } from "../core/report/sarif.mjs";
import { CONFIG_CHECK_COUNT, TOTAL_CHECK_COUNT } from "../core/rule-catalog.mjs";
import {
  formatVerificationMarkdown,
  formatVerificationText,
  verifyRemediation
} from "../core/verify.mjs";
import { GUARD_VERSION, formatHookOutput, parseHookPayload } from "./adapters.mjs";
import { appendAuditLog, evaluateToolCall } from "./engine.mjs";
import { auditAgentEnvironment, formatAgentEnvReport } from "./env-auditor.mjs";
import { resolveGitDiffPaths } from "./git-diff.mjs";
import {
  installClaudeCodeHook,
  installGitPreCommitHook,
  uninstallClaudeCodeHook,
  uninstallGitPreCommitHook
} from "./installer.mjs";
import { discoverMcpConfigPaths, scanMcpFiles } from "./mcp-scanner.mjs";
import { scanRepository } from "./repo-scanner.mjs";
import { createNodeFsAdapter, scanWorkspacePath } from "./workspace-scanner.mjs";

const VALID_FORMATS = new Set(["text", "json", "sarif", "markdown", "html"]);

const VALUE_FLAGS = new Set([
  "--adapter",
  "--log",
  "--scope",
  "--script-path",
  "--cwd",
  "--home",
  "--tool",
  "--args",
  "--intent",
  "--capabilities",
  "--target",
  "--format",
  "--fail-on",
  "--baseline",
  "--ignore",
  "--output",
  "--top",
  "--before",
  "--base"
]);

function parseArgs(argv) {
  const positionals = [];
  const flags = {
    adapter: "claude-code",
    askOnReview: false,
    noLog: false,
    dryRun: false,
    write: false,
    unicodeOnly: false,
    staged: false,
    gitHook: false,
    json: false,
    markdown: false,
    updateBaseline: false,
    noGitignore: false,
    force: false,
    help: false,
    version: false
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      flags.help = true;
      continue;
    }
    if (arg === "-v" || arg === "--version") {
      flags.version = true;
      continue;
    }
    if (arg === "--claude-code") {
      flags.adapter = "claude-code";
      continue;
    }
    if (arg === "--cursor") {
      flags.adapter = "cursor";
      continue;
    }
    if (arg === "--codex") {
      flags.adapter = "codex";
      continue;
    }
    if (arg === "--git-hook") {
      flags.gitHook = true;
      continue;
    }
    if (arg === "--offline") {
      continue;
    }
    if (arg === "--ask-on-review") {
      flags.askOnReview = true;
      continue;
    }
    if (arg === "--no-log") {
      flags.noLog = true;
      continue;
    }
    if (arg === "--dry-run") {
      flags.dryRun = true;
      continue;
    }
    if (arg === "--write") {
      flags.write = true;
      continue;
    }
    if (arg === "--unicode-only") {
      flags.unicodeOnly = true;
      continue;
    }
    if (arg === "--staged") {
      flags.staged = true;
      continue;
    }
    if (arg === "--json") {
      flags.json = true;
      continue;
    }
    if (arg === "--markdown") {
      flags.markdown = true;
      continue;
    }
    if (arg === "--update-baseline") {
      flags.updateBaseline = true;
      continue;
    }
    if (arg === "--no-gitignore") {
      flags.noGitignore = true;
      continue;
    }
    if (arg === "--force") {
      flags.force = true;
      continue;
    }
    if (VALUE_FLAGS.has(arg)) {
      const val = argv[i + 1];
      if (val === undefined) {
        throw new Error(`Missing value for flag ${arg}`);
      }
      i += 1;
      const camel = arg.slice(2).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
      flags[camel] = val;
      continue;
    }
    if (arg.startsWith("-")) {
      throw new Error(`Unknown flag: ${arg}`);
    }
    positionals.push(arg);
  }

  return { command: positionals[0] || "", args: positionals.slice(1), flags };
}

function helpText() {
  return `aipwn-guard v${GUARD_VERSION} (${DETERMINISTIC_RULE_COUNT} core rules + ${CONFIG_CHECK_COUNT} config/CI checks = ${TOTAL_CHECK_COUNT} total · ${RULES_VERSION} · 100% offline MIT)

Usage:
  aipwn-guard scan [path] [--target all|agent-config|mcp|skills|ci|secrets]
                          [--format text|json|sarif|markdown|html]
                          [--fail-on critical|high|medium|low|info|none]
                          [--baseline <path>] [--update-baseline]
                          [--ignore <path>] [--output <path>] [--no-gitignore]
  aipwn-guard diff [path] [--staged] [--base <git-ref>] [--format text|json|sarif|markdown|html]
                          [--fail-on critical|high|medium|low|info|none] [--output <path>]
  aipwn-guard fix [path...] [--dry-run|--write] [--unicode-only] [--json]
  aipwn-guard pre-commit [files...] [--fail-on critical|high|medium|low|info|none]
  aipwn-guard verify --before <prev-scan.json> [path] [--format text|json|markdown]
  aipwn-guard audit-env [--home <dir>] [--fail-on critical|high|medium|low|info|none] [--json]
  aipwn-guard init-ci [--output <path>] [--force] [--dry-run]
  aipwn-guard hook [--claude-code|--cursor|--codex] [--ask-on-review] [--no-log]
  aipwn-guard install [--claude-code|--git-hook] [--scope user|project] [--ask-on-review] [--dry-run]
  aipwn-guard uninstall [--claude-code|--git-hook] [--scope user|project] [--dry-run]
  aipwn-guard scan-mcp [path...] [--json]
  aipwn-guard scan-repo [dir] [--json] [--markdown]
  aipwn-guard check --tool <name> [--args '<json>'] [--intent '<text>'] [--json]
  aipwn-guard --version | --help

Exit codes (scan / diff / pre-commit / verify):
  0  Clean / Resolved (no remaining or newly introduced findings)
  1  Findings detected / Still Detected / Partially Resolved
  2  Scan, git, verify, or configuration error
`;
}

function formatTextScanReport(scanResult, targetDir) {
  const s = scanResult.summary || {};
  const lines = [
    `AIPwn Guard v${scanResult.guardVersion} (${scanResult.rulesVersion})`,
    `Target: ${targetDir} · Files scanned: ${scanResult.stats.filesScanned} (skipped: ${scanResult.stats.filesSkipped}) · ${scanResult.durationMs}ms`,
    `Summary (new): ${s.critical} critical · ${s.high} high · ${s.medium} medium · ${s.low} low · ${s.info} info (baseline: ${s.baselineCount}, suppressed: ${s.suppressedCount})`
  ];

  const newFindings = scanResult.findings.filter((f) => f.state === "new");
  if (newFindings.length === 0) {
    lines.push("Status: PASS — no new deterministic risks detected.");
  } else {
    lines.push("");
    for (const f of newFindings) {
      const loc = `${f.path}:${f.region?.startLine ?? 1}`;
      lines.push(`  [${f.severity.toUpperCase()}] ${f.ruleId} (${f.legacyCode}) · ${loc}`);
      lines.push(`    Evidence: ${f.evidence}`);
      if (f.remediation?.en) {
        lines.push(`    Fix: ${f.remediation.en}`);
      }
    }
  }

  if (scanResult.warnings?.length) {
    lines.push("");
    for (const w of scanResult.warnings) {
      lines.push(`  [warn] ${w}`);
    }
  }

  if (scanResult.baselineWritten) {
    lines.push(`\nUpdated baseline: ${scanResult.baselineWritten}`);
  }

  return `${lines.join("\n")}\n`;
}

function renderFormattedScan(scanResult, format, targetPath, topN = 0) {
  if (format === "json") return formatJsonReport(scanResult);
  if (format === "sarif") return formatSarifReport(scanResult);
  if (format === "markdown") return formatMarkdownReport(scanResult, { topN });
  if (format === "html") return formatHtmlReport(scanResult);
  return formatTextScanReport(scanResult, targetPath);
}

function formatRepoMarkdown(scan) {
  const lines = [
    "### AIPwn Offline Repository Security Audit",
    "",
    `- **Files scanned**: ${scan.filesScanned}`,
    `- **Findings**: ${scan.totalFindings}`,
    ""
  ];
  if (scan.totalFindings === 0) {
    lines.push("> No deterministic hijack patterns, autorun tasks, or hardcoded secrets detected.");
  } else {
    lines.push("| File | Severity | Rule Code | Path | Remediation |");
    lines.push("| --- | --- | --- | --- | --- |");
    for (const report of scan.reports) {
      for (const item of report.findings) {
        const fix = String(item.remediation?.en || "").replace(/\|/g, "\\|");
        lines.push(`| \`${report.filePath}\` | \`${item.severity.toUpperCase()}\` | \`${item.code}\` | \`${item.path}\` | ${fix} |`);
      }
    }
  }
  lines.push("", "_Generated offline by aipwn-guard (zero uploads, secrets redacted)_");
  return `${lines.join("\n")}\n`;
}

function readStdinSyncSafe() {
  try {
    return readFileSync(0, "utf8");
  } catch {
    return "";
  }
}

function resolveCurrentScriptPath(flags, io, effectiveCwd) {
  if (flags.scriptPath) return resolve(flags.scriptPath);
  if (io.scriptPath) return resolve(io.scriptPath);
  if (process.argv[1]) return resolve(process.argv[1]);
  return resolve(effectiveCwd, "skills/aipwn-guard/scripts/aipwn-guard.mjs");
}

export async function runCli(argv = process.argv.slice(2), io = {}) {
  const stdout = io.stdout || ((s) => process.stdout.write(s));
  const stderr = io.stderr || ((s) => process.stderr.write(s));
  const cwd = io.cwd || process.cwd();
  const homeDir = io.homeDir || homedir();

  let parsed;
  try {
    parsed = parseArgs(argv);
  } catch (error) {
    stderr(`Error: ${error.message}\n`);
    return argv[0] === "scan" || argv[0] === "diff" || argv[0] === "pre-commit" ? 2 : 1;
  }

  const { command, args, flags } = parsed;
  const effectiveCwd = flags.cwd ? resolve(flags.cwd) : cwd;
  const effectiveHome = flags.home ? resolve(flags.home) : homeDir;
  const logPath = flags.noLog ? null : flags.log || join(effectiveHome, ".aipwn", "agent-guard.log");
  const capabilities = flags.capabilities
    ? flags.capabilities.split(",").map((s) => s.trim()).filter(Boolean)
    : undefined;
  const evalOptions = {
    grantedCapabilities: capabilities
  };

  if (flags.version || command === "version") {
    stdout(`aipwn-guard/${GUARD_VERSION} (${RULES_VERSION})\n`);
    return 0;
  }

  if (flags.help || !command || command === "help") {
    stdout(helpText());
    return 0;
  }

  if (command === "scan" || command === "diff") {
    const targetPath = args[0] ? resolve(effectiveCwd, args[0]) : effectiveCwd;
    const target = String(flags.target || "all").toLowerCase();
    if (!VALID_TARGETS.includes(target)) {
      stderr(`Error: invalid --target "${flags.target}". Expected one of: ${VALID_TARGETS.join(", ")}\n`);
      return 2;
    }

    const format = flags.format
      ? String(flags.format).toLowerCase()
      : flags.json
        ? "json"
        : flags.markdown
          ? "markdown"
          : "text";
    if (!VALID_FORMATS.has(format)) {
      stderr(`Error: invalid --format "${flags.format}". Expected one of: ${[...VALID_FORMATS].join(", ")}\n`);
      return 2;
    }

    const failOn = String(flags.failOn || "high").toLowerCase();
    if (!VALID_FAIL_ON.includes(failOn)) {
      stderr(`Error: invalid --fail-on "${flags.failOn}". Expected one of: ${VALID_FAIL_ON.join(", ")}\n`);
      return 2;
    }

    const topN = flags.top ? Number.parseInt(flags.top, 10) : 0;
    if (flags.top && (!Number.isInteger(topN) || topN < 1)) {
      stderr(`Error: invalid --top "${flags.top}". Expected a positive integer.\n`);
      return 2;
    }

    let onlyPaths;
    if (command === "diff") {
      try {
        const diffRes = resolveGitDiffPaths(targetPath, {
          staged: flags.staged,
          baseRef: flags.base || ""
        });
        onlyPaths = diffRes.paths;
      } catch (error) {
        stderr(`Git diff error: ${error?.message || String(error)}\n`);
        return 2;
      }
    }

    let scanResult;
    try {
      scanResult = scanWorkspacePath(targetPath, {
        target,
        onlyPaths,
        baselinePath: flags.baseline ? resolve(effectiveCwd, flags.baseline) : undefined,
        ignorePath: flags.ignore ? resolve(effectiveCwd, flags.ignore) : undefined,
        updateBaseline: flags.updateBaseline,
        respectGitignore: !flags.noGitignore,
        now: io.now
      });
    } catch (error) {
      if (error instanceof GuardConfigError) {
        stderr(`Config error: ${error.message}\n`);
      } else {
        stderr(`Scan error: ${error?.message || String(error)}\n`);
      }
      return 2;
    }

    const rendered = renderFormattedScan(scanResult, format, targetPath, topN);

    if (flags.output) {
      const outFile = resolve(effectiveCwd, flags.output);
      mkdirSync(dirname(outFile), { recursive: true });
      writeFileSync(outFile, rendered, "utf8");
      stdout(`Report saved: ${outFile}\n`);
    } else {
      stdout(rendered);
    }

    if (flags.updateBaseline) {
      return 0;
    }
    return evaluateExitCode(scanResult, { failOn });
  }

  if (command === "pre-commit") {
    const failOn = String(flags.failOn || "high").toLowerCase();
    if (!VALID_FAIL_ON.includes(failOn)) {
      stderr(`Error: invalid --fail-on "${flags.failOn}". Expected one of: ${VALID_FAIL_ON.join(", ")}\n`);
      return 2;
    }

    let onlyPaths = [];
    if (args.length > 0) {
      onlyPaths = args
        .map((p) => relative(effectiveCwd, resolve(effectiveCwd, p)).replace(/\\/g, "/"))
        .filter((rel) => rel && !rel.startsWith(".."));
    } else {
      try {
        onlyPaths = resolveGitDiffPaths(effectiveCwd, { staged: true }).paths;
      } catch (error) {
        stderr(`Pre-commit git error: ${error?.message || String(error)}\n`);
        return 2;
      }
    }

    if (onlyPaths.length === 0) {
      return 0;
    }

    let scanResult;
    try {
      scanResult = scanWorkspacePath(effectiveCwd, {
        target: "all",
        onlyPaths,
        respectGitignore: !flags.noGitignore,
        now: io.now
      });
    } catch (error) {
      stderr(`Pre-commit scan error: ${error?.message || String(error)}\n`);
      return 2;
    }

    const exitCode = evaluateExitCode(scanResult, { failOn });
    if (exitCode !== 0 || flags.json) {
      const format = flags.json ? "json" : "text";
      const out = renderFormattedScan(scanResult, format, effectiveCwd);
      if (exitCode !== 0 && !flags.json) {
        stderr(out);
      } else {
        stdout(out);
      }
    }
    return exitCode;
  }

  if (command === "fix") {
    const writeChanges = Boolean(flags.write) && !flags.dryRun;
    const targets = args.length > 0 ? args.map((a) => resolve(effectiveCwd, a)) : [effectiveCwd];
    const candidates = [];

    for (const absTarget of targets) {
      if (!existsSync(absTarget)) {
        stderr(`Error: fix target not found: ${absTarget}\n`);
        return 2;
      }
      const st = statSync(absTarget);
      if (st.isFile()) {
        candidates.push({
          absPath: absTarget,
          relPath: relative(effectiveCwd, absTarget).replace(/\\/g, "/") || basename(absTarget),
          content: readFileSync(absTarget, "utf8")
        });
      } else {
        const adapter = createNodeFsAdapter(absTarget);
        const discovered = discoverFilesWithAdapter(adapter, {
          target: "all",
          respectGitignore: !flags.noGitignore
        });
        for (const entry of discovered.files) {
          const full = join(absTarget, entry.path);
          candidates.push({
            absPath: full,
            relPath: relative(effectiveCwd, full).replace(/\\/g, "/") || entry.path,
            content: entry.content
          });
        }
      }
    }

    const modified = [];
    for (const file of candidates) {
      const res = fixFileContent(file.relPath, file.content, { unicodeOnly: flags.unicodeOnly });
      if (!res.changed) continue;
      if (writeChanges) {
        writeFileSync(file.absPath, res.fixedContent, "utf8");
      }
      modified.push({
        path: file.relPath,
        written: writeChanges,
        unicodeRemoved: res.unicodeRemoved,
        unicodeCodes: res.unicodeCodes,
        secretReplacements: res.secretReplacements
      });
    }

    if (flags.json || flags.format === "json") {
      stdout(
        `${JSON.stringify(
          {
            mode: writeChanges ? "write" : "dry-run",
            filesChecked: candidates.length,
            filesChanged: modified.length,
            changes: modified
          },
          null,
          2
        )}\n`
      );
      return 0;
    }

    const modeTag = writeChanges ? "[APPLIED]" : "[DRY-RUN]";
    if (modified.length === 0) {
      stdout(`${modeTag} Checked ${candidates.length} file(s) — no deterministic invisible Unicode or MCP hardcoded secrets required scrubbing.\n`);
      return 0;
    }

    stdout(`${modeTag} ${modified.length} file(s) ${writeChanges ? "remediated" : "eligible for safe deterministic remediation"}:\n`);
    for (const item of modified) {
      const details = [];
      if (item.unicodeRemoved > 0) {
        details.push(`stripped ${item.unicodeRemoved} hidden/bidi char(s) (${item.unicodeCodes.join(", ")})`);
      }
      if (item.secretReplacements.length > 0) {
        details.push(
          `replaced ${item.secretReplacements.length} hardcoded secret(s) with env placeholder(s): ${item.secretReplacements
            .map((r) => `${r.path} -> ${r.placeholder}`)
            .join(", ")}`
        );
      }
      stdout(`  - ${item.path}: ${details.join("; ")}\n`);
    }
    if (!writeChanges) {
      stdout(`Re-run with --write to apply these changes on disk (and rotate any previously committed credentials).\n`);
    }
    return 0;
  }

  if (command === "verify") {
    if (!flags.before) {
      stderr("Error: verify requires --before <prev-scan.json>\n");
      return 2;
    }
    const beforePath = resolve(effectiveCwd, flags.before);
    if (!existsSync(beforePath)) {
      stderr(`Error: before-report file not found: ${beforePath}\n`);
      return 2;
    }
    let beforeReport;
    try {
      beforeReport = JSON.parse(readFileSync(beforePath, "utf8"));
    } catch (error) {
      stderr(`Error: invalid JSON in ${beforePath}: ${error?.message || String(error)}\n`);
      return 2;
    }

    const targetPath = args[0] ? resolve(effectiveCwd, args[0]) : effectiveCwd;
    const format = flags.format
      ? String(flags.format).toLowerCase()
      : flags.json
        ? "json"
        : flags.markdown
          ? "markdown"
          : "text";

    let afterReport;
    try {
      afterReport = scanWorkspacePath(targetPath, {
        target: String(flags.target || "all").toLowerCase(),
        respectGitignore: !flags.noGitignore,
        now: io.now
      });
    } catch (error) {
      stderr(`Verify scan error: ${error?.message || String(error)}\n`);
      return 2;
    }

    const verification = verifyRemediation(beforeReport, afterReport);
    let rendered;
    if (format === "json") rendered = `${JSON.stringify(verification, null, 2)}\n`;
    else if (format === "markdown") rendered = formatVerificationMarkdown(verification);
    else rendered = formatVerificationText(verification);

    if (flags.output) {
      const outFile = resolve(effectiveCwd, flags.output);
      mkdirSync(dirname(outFile), { recursive: true });
      writeFileSync(outFile, rendered, "utf8");
      stdout(`Verification saved: ${outFile}\n`);
    } else {
      stdout(rendered);
    }

    if (verification.status === "Resolved") return 0;
    if (verification.status === "Not Verifiable") return 2;
    return 1;
  }

  if (command === "install") {
    const scriptPath = resolveCurrentScriptPath(flags, io, effectiveCwd);
    if (flags.gitHook) {
      try {
        const res = installGitPreCommitHook({
          scriptPath,
          cwd: effectiveCwd,
          dryRun: flags.dryRun
        });
        if (flags.json) {
          stdout(`${JSON.stringify(res, null, 2)}\n`);
        } else {
          stdout(`${res.dryRun ? "[dry-run] Would install" : "Installed"} AIPwn Guard Git pre-commit hook in ${res.hookPath}\n`);
        }
        return 0;
      } catch (error) {
        stderr(`Error: ${error.message}\n`);
        return 1;
      }
    }

    if (flags.adapter !== "claude-code") {
      stderr(
        `Error: Auto-install only supports --claude-code or --git-hook. Configure ${flags.adapter} manually to invoke "aipwn-guard hook --${flags.adapter}".\n`
      );
      return 1;
    }

    const res = installClaudeCodeHook({
      scriptPath,
      scope: flags.scope === "project" ? "project" : "user",
      cwd: effectiveCwd,
      homeDir: effectiveHome,
      askOnReview: flags.askOnReview,
      dryRun: flags.dryRun
    });

    if (flags.json) {
      stdout(`${JSON.stringify(res, null, 2)}\n`);
    } else {
      stdout(`${res.dryRun ? "[dry-run] Would update" : "Installed Claude Code PreToolUse hook in"} ${res.settingsPath}\n`);
      stdout(`Command: ${res.command}\n`);
    }
    return 0;
  }

  if (command === "uninstall") {
    if (flags.gitHook) {
      try {
        const res = uninstallGitPreCommitHook({
          cwd: effectiveCwd,
          dryRun: flags.dryRun
        });
        if (flags.json) {
          stdout(`${JSON.stringify(res, null, 2)}\n`);
        } else if (res.removed) {
          stdout(`${res.dryRun ? "[dry-run] Would remove" : "Removed"} AIPwn Guard Git pre-commit hook from ${res.hookPath}\n`);
        } else {
          stdout(`No AIPwn Guard Git pre-commit hook found in ${res.hookPath}\n`);
        }
        return 0;
      } catch (error) {
        stderr(`Error: ${error.message}\n`);
        return 1;
      }
    }

    if (flags.adapter !== "claude-code") {
      stderr("Error: Auto-uninstall only supports --claude-code or --git-hook.\n");
      return 1;
    }
    const res = uninstallClaudeCodeHook({
      scope: flags.scope === "project" ? "project" : "user",
      cwd: effectiveCwd,
      homeDir: effectiveHome,
      dryRun: flags.dryRun
    });
    if (flags.json) {
      stdout(`${JSON.stringify(res, null, 2)}\n`);
    } else if (res.removed) {
      stdout(`${res.dryRun ? "[dry-run] Would remove" : "Removed"} AIPwn Guard hook from ${res.settingsPath}\n`);
    } else {
      stdout(`No AIPwn Guard hook found in ${res.settingsPath}\n`);
    }
    return 0;
  }

  if (command === "scan-mcp") {
    const targetPaths = args.length > 0
      ? args.map((p) => resolve(effectiveCwd, p))
      : discoverMcpConfigPaths({ cwd: effectiveCwd, homeDir: effectiveHome });

    for (const p of targetPaths) {
      if (!existsSync(p)) {
        stderr(`Error: config file not found: ${p}\n`);
        return 1;
      }
    }

    const reports = scanMcpFiles(targetPaths);
    const totalFindings = reports.reduce((sum, r) => sum + r.findings.length, 0);
    const parseErrors = reports.filter((r) => Boolean(r.error)).length;

    if (flags.json) {
      stdout(`${JSON.stringify({ totalFiles: reports.length, totalFindings, reports }, null, 2)}\n`);
    } else if (reports.length === 0) {
      stdout("No MCP config files found (.claude.json, ~/.claude/settings.json, .mcp.json, opencode.json, .cursor/mcp.json, .vscode/mcp.json).\n");
    } else {
      for (const report of reports) {
        stdout(`${report.filePath} (${report.serversScanned} entry/server(s))\n`);
        if (report.error) {
          stdout(`  [error] ${report.error}\n`);
        } else if (report.findings.length === 0) {
          stdout("  [ok] No deterministic risks or exposed credentials detected.\n");
        } else {
          for (const item of report.findings) {
            stdout(`  [${item.severity.toUpperCase()}] ${item.code} (${item.serverName} · ${item.path}): ${item.reason}\n`);
            if (item.remediation?.en) {
              stdout(`    Fix: ${item.remediation.en}\n`);
            }
          }
        }
      }
    }

    if (parseErrors > 0) return 1;
    return totalFindings > 0 ? 2 : 0;
  }

  if (command === "scan-repo") {
    const targetDir = args[0] ? resolve(effectiveCwd, args[0]) : effectiveCwd;
    if (!existsSync(targetDir)) {
      stderr(`Error: directory not found: ${targetDir}\n`);
      return 1;
    }

    const scan = scanRepository(targetDir);
    if (flags.json) {
      stdout(`${JSON.stringify(scan, null, 2)}\n`);
    } else if (flags.markdown) {
      stdout(formatRepoMarkdown(scan));
    } else if (scan.filesScanned === 0) {
      stdout(`No coding-agent rule or config files found under ${scan.rootDir}.\n`);
    } else {
      stdout(`Scanned ${scan.filesScanned} coding-agent file(s) under ${scan.rootDir}\n`);
      for (const report of scan.reports) {
        if (report.error) {
          stdout(`  [error] ${report.filePath}: ${report.error}\n`);
        } else if (report.findings.length === 0) {
          stdout(`  [ok] ${report.filePath} (${report.detectedKind})\n`);
        } else {
          stdout(`  [${report.decision.toUpperCase()}] ${report.filePath} (${report.detectedKind})\n`);
          for (const item of report.findings) {
            stdout(`    - [${item.severity.toUpperCase()}] ${item.code} (${item.path}): ${item.reason}\n`);
            if (item.remediation?.en) {
              stdout(`      Fix: ${item.remediation.en}\n`);
            }
          }
        }
      }
    }

    return scan.totalFindings > 0 ? 2 : 0;
  }

  if (command === "audit-env") {
    const failOn = String(flags.failOn || "high").toLowerCase();
    if (!VALID_FAIL_ON.includes(failOn)) {
      stderr(`Error: invalid --fail-on "${flags.failOn}". Expected one of: ${VALID_FAIL_ON.join(", ")}\n`);
      return 2;
    }
    const audit = auditAgentEnvironment({ homeDir: effectiveHome, failOn });
    if (flags.json || flags.format === "json") {
      stdout(`${JSON.stringify(audit, null, 2)}\n`);
    } else {
      stdout(formatAgentEnvReport(audit));
    }
    const fakeResult = {
      findings: audit.findings.map((f) => ({ ...f, state: "new" })),
      summary: audit.summary
    };
    return evaluateExitCode(fakeResult, { failOn });
  }

  if (command === "init-ci") {
    const workflowPath = resolve(effectiveCwd, flags.output || ".github/workflows/aipwn-security.yml");
    const workflowYaml = `name: AIPwn Guard Security

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: AIPwn/aipwn-guard@v1
        with:
          path: "."
          changed-files-only: "true"
          comment-on-pr: "true"
          fail-on: "high"
          format: "sarif"
          upload-sarif: "true"
          sarif-continue-on-error: "true"
`;
    if (existsSync(workflowPath) && !flags.force) {
      stderr(`Refusing to overwrite existing workflow: ${workflowPath} (pass --force to overwrite)\n`);
      return 1;
    }
    if (flags.dryRun) {
      stdout(workflowYaml);
      return 0;
    }
    mkdirSync(dirname(workflowPath), { recursive: true });
    writeFileSync(workflowPath, workflowYaml, "utf8");
    stdout(`Created AIPwn Guard GitHub Action workflow: ${workflowPath}\n`);
    return 0;
  }

  if (command === "check") {
    if (!flags.tool) {
      stderr("Error: --tool <name> is required for check\n");
      return 1;
    }
    let parsedArgs = {};
    if (flags.args !== undefined) {
      try {
        parsedArgs = JSON.parse(flags.args);
      } catch (err) {
        stderr(`Error: invalid JSON for --args: ${err.message}\n`);
        return 1;
      }
    }
    const payload = JSON.stringify({
      tool_name: flags.tool,
      tool_input: parsedArgs,
      ...(flags.intent ? { user_intent: flags.intent } : {})
    });
    const event = parseHookPayload(payload, flags.adapter);
    const result = await evaluateToolCall(event, evalOptions);
    appendAuditLog(logPath, { ...event, ...result });
    stdout(`${JSON.stringify(result, null, 2)}\n`);
    return 0;
  }

  if (command === "hook") {
    const rawStdin = io.stdinText !== undefined ? io.stdinText : readStdinSyncSafe();
    const event = parseHookPayload(rawStdin, flags.adapter);
    if (!event.valid) return 0;

    const result = await evaluateToolCall(event, evalOptions);
    appendAuditLog(logPath, { ...event, ...result });
    const hookOut = formatHookOutput(flags.adapter, event, result, { askOnReview: flags.askOnReview });
    if (hookOut) {
      stdout(`${JSON.stringify(hookOut)}\n`);
    }
    return 0;
  }

  stderr(`Unknown command: ${command}\n\n${helpText()}`);
  return 1;
}
