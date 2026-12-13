/**
 * GitHub Action runner for AIPwn Guard v0.3.0 (zero runtime dependencies).
 *
 * Capabilities:
 * - Offline workspace scan of AI coding agent rules, MCP manifests, skills, hooks & 2-hop ref chains
 * - Optional PR incremental scanning (`changed-files-only: true`) with fail-safe fallback
 * - SARIF 2.1.0, JSON, HTML, and Markdown report outputs
 * - Top-N new-findings summary in `$GITHUB_STEP_SUMMARY` + native workflow annotations
 * - Optional idempotent sticky PR comment (`comment-on-pr: true`) with fork-PR graceful degradation
 * - Baseline (`.aipwn/baseline.json`) and expiring suppressions (`.aipwn/ignore.yml`)
 */

import { execFileSync } from "node:child_process";
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";
import { normalizePosixPath, VALID_TARGETS } from "../core/discovery.mjs";
import { evaluateExitCode, GuardConfigError, VALID_FAIL_ON } from "../core/policy.mjs";
import { formatHtmlReport } from "../core/report/html.mjs";
import { formatJsonReport } from "../core/report/json.mjs";
import { formatMarkdownReport } from "../core/report/markdown.mjs";
import { formatSarifReport } from "../core/report/sarif.mjs";
import { scanWorkspacePath } from "../cli/workspace-scanner.mjs";

const VALID_ACTION_FORMATS = new Set(["sarif", "json", "markdown", "html"]);
export const PR_COMMENT_MARKER = "<!-- aipwn-guard-pr-comment -->";

function getInput(env, name, fallback = "") {
  const key = `INPUT_${name.toUpperCase().replace(/-/g, "_")}`;
  const raw = env[key];
  if (raw === undefined || raw === null) return fallback;
  const trimmed = String(raw).trim();
  return trimmed === "" ? fallback : trimmed;
}

function writeGithubOutput(outputPath, entries) {
  if (!outputPath) return;
  const lines = Object.entries(entries).map(([k, v]) => `${k}=${String(v ?? "")}`);
  appendFileSync(outputPath, `${lines.join("\n")}\n`, "utf8");
}

function escapeAnnotation(text) {
  return String(text || "")
    .replaceAll("%", "%25")
    .replaceAll("\r", "%0D")
    .replaceAll("\n", "%0A");
}

function readEventPayload(env) {
  const eventPath = env.GITHUB_EVENT_PATH;
  if (!eventPath || !existsSync(eventPath)) return null;
  try {
    return JSON.parse(readFileSync(eventPath, "utf8"));
  } catch {
    return null;
  }
}

function resolvePullRequestNumber(env, eventPayload) {
  const fromPayload = eventPayload?.pull_request?.number ?? eventPayload?.issue?.number;
  if (Number.isInteger(fromPayload) && fromPayload > 0) return fromPayload;
  const ref = String(env.GITHUB_REF || "");
  const m = ref.match(/^refs\/pull\/(\d+)\//);
  return m ? Number.parseInt(m[1], 10) : null;
}

function parseExplicitChangedFiles(rawList, scanRoot, cwd) {
  const parts = String(rawList || "")
    .split(/[\r\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const out = [];
  for (const item of parts) {
    const abs = resolve(cwd, item);
    const rel = normalizePosixPath(relative(scanRoot, abs));
    if (rel && !rel.startsWith("..")) out.push(rel);
  }
  return [...new Set(out)];
}

/**
 * Resolve changed repository paths relative to `scanRoot` for PR incremental scans.
 * Returns `{ paths: string[] | null, warning: string | null }`.
 * When `paths` is null, caller falls back safely to a full scan.
 */
export function resolveChangedFiles({ env, cwd, scanRoot, explicitList, eventPayload }) {
  if (explicitList) {
    return {
      paths: parseExplicitChangedFiles(explicitList, scanRoot, cwd),
      warning: null
    };
  }

  const runGit = (args) =>
    execFileSync("git", args, {
      cwd: scanRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"]
    }).trim();

  let prefix = "";
  try {
    const rawPrefix = runGit(["rev-parse", "--show-prefix"]);
    prefix = rawPrefix ? `${normalizePosixPath(rawPrefix).replace(/\/+$/, "")}/` : "";
  } catch {
    return {
      paths: null,
      warning: "changed-files-only requested outside a git repository; falling back to full workspace scan."
    };
  }

  const baseSha = eventPayload?.pull_request?.base?.sha || "";
  const headSha = eventPayload?.pull_request?.head?.sha || "HEAD";
  const baseRef = env.GITHUB_BASE_REF ? `origin/${env.GITHUB_BASE_REF}` : "";
  const candidates = [];
  if (baseSha) candidates.push([baseSha, headSha]);
  if (baseRef) candidates.push([`${baseRef}...HEAD`]);
  candidates.push(["HEAD~1", "HEAD"]);

  let diffOut = null;
  for (const spec of candidates) {
    try {
      diffOut = runGit(["diff", "--name-only", "--diff-filter=ACMR", ...spec]);
      break;
    } catch {
      // Try next diff range candidate
    }
  }

  if (diffOut === null) {
    return {
      paths: null,
      warning:
        "changed-files-only could not compute git diff (shallow clone? set actions/checkout fetch-depth: 0 or 2); falling back to full workspace scan."
    };
  }

  const relPaths = [];
  for (const line of diffOut.split(/\r?\n/).map((s) => normalizePosixPath(s.trim())).filter(Boolean)) {
    if (!prefix) {
      relPaths.push(line);
    } else if (line.startsWith(prefix)) {
      const sub = line.slice(prefix.length);
      if (sub) relPaths.push(sub);
    }
  }
  return { paths: [...new Set(relPaths)], warning: null };
}

/**
 * Build a concise, redacted sticky Markdown PR comment with zero secret echo.
 */
export function buildPrCommentBody(scanResult, { exitCode, topN = 5, changedOnly = false } = {}) {
  const newCount = scanResult.summary.newCount;
  const header =
    exitCode !== 0
      ? "### ❌ AIPwn Guard — Action Required"
      : newCount > 0
        ? "### ⚠️ AIPwn Guard — Review Recommended"
        : "### ✅ AIPwn Guard — Passed";

  const modeLabel = changedOnly ? "PR changed files (+ 2-hop ref chains)" : "Full workspace";
  const lines = [
    PR_COMMENT_MARKER,
    header,
    "",
    `| Metric | Value |`,
    `| --- | --- |`,
    `| Scope | ${modeLabel} (\`${scanResult.stats.filesScanned}\` files scanned) |`,
    `| New Findings | **${newCount}** (Critical: ${scanResult.summary.critical} · High: ${scanResult.summary.high} · Medium: ${scanResult.summary.medium} · Low: ${scanResult.summary.low}) |`,
    `| Baseline / Suppressed | ${scanResult.summary.baselineCount} baseline · ${scanResult.summary.suppressedCount} suppressed |`,
    `| Engine | AIPwn Guard \`v${scanResult.guardVersion}\` · Rules \`${scanResult.rulesVersion}\` · Offline |`,
    ""
  ];

  const newFindings = scanResult.findings.filter((f) => f.state === "new");
  if (newFindings.length > 0) {
    lines.push(`#### Top ${Math.min(topN, newFindings.length)} New Findings (Redacted)`, "");
    lines.push("| Severity | Rule | Location | Evidence & Remediation |");
    lines.push("| --- | --- | --- | --- |");
    for (const f of newFindings.slice(0, topN)) {
      const loc = `${f.path}:${f.region?.startLine ?? 1}`;
      const sev = f.severity.toUpperCase();
      const fix = f.remediation?.en || "Inspect and remediate.";
      const cleanEvidence = String(f.evidence || "").replaceAll("|", "\\|").replaceAll("\n", " ");
      const cleanFix = String(fix).replaceAll("|", "\\|").replaceAll("\n", " ");
      lines.push(`| **${sev}** | \`${f.ruleId}\` | \`${loc}\` | ${cleanEvidence}<br/>**Fix:** ${cleanFix} |`);
    }
    if (newFindings.length > topN) {
      lines.push("", `_…and ${newFindings.length - topN} more new finding(s) in the workflow Step Summary / SARIF report._`);
    }
    lines.push("");
  } else {
    lines.push("No new static rule findings detected in scanned agent configs, MCP manifests, skills, or hooks.", "");
  }

  lines.push(
    "> **Security boundary:** Deterministic offline static checks (`decision ≠ enforcement`). Static scans do not prove absence of semantic prompt injection; pair with OS/container sandboxing and least-privilege credentials. · [AIPwn Guard](https://aipwn.org/guard)"
  );

  return lines.join("\n");
}

/**
 * Create or update the sticky AIPwn Guard PR comment using Node 20 native `fetch`.
 * Gracefully degrades on fork PR 401/403 permissions without failing the scan.
 */
export async function upsertPrComment({ env, eventPayload, body, token, fetchImpl = globalThis.fetch }) {
  const repo = String(env.GITHUB_REPOSITORY || "").trim();
  const prNumber = resolvePullRequestNumber(env, eventPayload);
  if (!repo || !prNumber) {
    return { posted: false, warning: "comment-on-pr enabled, but no pull request context was detected; skipped PR comment." };
  }
  if (!token) {
    return { posted: false, warning: "comment-on-pr enabled, but github-token is empty; skipped PR comment." };
  }
  if (typeof fetchImpl !== "function") {
    return { posted: false, warning: "comment-on-pr requires Node 20+ fetch; skipped PR comment." };
  }

  const apiBase = String(env.GITHUB_API_URL || "https://api.github.com").replace(/\/+$/, "");
  const headers = {
    Accept: "application/vnd.github+json",
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
    "User-Agent": "aipwn-guard-action",
    "X-GitHub-Api-Version": "2022-11-28"
  };

  try {
    const listUrl = `${apiBase}/repos/${repo}/issues/${prNumber}/comments?per_page=100`;
    const listRes = await fetchImpl(listUrl, { method: "GET", headers });
    if (!listRes.ok) {
      return {
        posted: false,
        warning: `Unable to list PR comments (HTTP ${listRes.status} — check pull-requests: write permission or fork PR token scope); scan results remain in Step Summary.`
      };
    }
    const comments = await listRes.json();
    const existing = Array.isArray(comments)
      ? comments.find((c) => typeof c?.body === "string" && c.body.includes(PR_COMMENT_MARKER))
      : null;

    const targetUrl = existing
      ? `${apiBase}/repos/${repo}/issues/comments/${existing.id}`
      : `${apiBase}/repos/${repo}/issues/${prNumber}/comments`;
    const method = existing ? "PATCH" : "POST";

    const writeRes = await fetchImpl(targetUrl, {
      method,
      headers,
      body: JSON.stringify({ body })
    });
    if (!writeRes.ok) {
      return {
        posted: false,
        warning: `Unable to ${existing ? "update" : "post"} PR comment (HTTP ${writeRes.status} — check pull-requests: write permission or fork PR token scope); scan results remain in Step Summary.`
      };
    }
    return { posted: true, updated: Boolean(existing), warning: null };
  } catch (err) {
    return {
      posted: false,
      warning: `PR comment request failed (${err?.message || "network error"}); scan results remain in Step Summary.`
    };
  }
}

export async function runGuardAction(io = {}) {
  const env = io.env || process.env;
  const cwd = io.cwd || process.cwd();
  const stdout = io.stdout || ((s) => process.stdout.write(s));
  const stderr = io.stderr || ((s) => process.stderr.write(s));

  const targetPath = resolve(cwd, getInput(env, "path", "."));
  const target = getInput(env, "target", "all").toLowerCase();
  const failOn = getInput(env, "fail-on", "high").toLowerCase();
  const format = getInput(env, "format", "sarif").toLowerCase();
  const uploadSarif = getInput(env, "upload-sarif", "true").toLowerCase() === "true";
  const changedFilesOnly = getInput(env, "changed-files-only", "false").toLowerCase() === "true";
  const explicitChangedFiles = getInput(env, "changed-files", "");
  const commentOnPr = getInput(env, "comment-on-pr", "false").toLowerCase() === "true";
  const githubToken = getInput(env, "github-token", env.GITHUB_TOKEN || "");
  const baselineInput = getInput(env, "baseline", "");
  const ignoreInput = getInput(env, "ignore", "");
  const summaryTopRaw = getInput(env, "summary-top", "5");
  const summaryTop = Number.parseInt(summaryTopRaw, 10);
  const defaultOut = format === "sarif" ? "aipwn-guard.sarif" : `aipwn-guard.${format === "markdown" ? "md" : format}`;
  const outputFile = resolve(cwd, getInput(env, "output", defaultOut));
  const githubOutputPath = env.GITHUB_OUTPUT || "";
  const githubSummaryPath = env.GITHUB_STEP_SUMMARY || "";
  const deferExit = getInput(env, "defer-exit", "false").toLowerCase() === "true";

  const failConfig = (msg) => {
    stderr(`::error::AIPwn Guard configuration error: ${escapeAnnotation(msg)}\n`);
    writeGithubOutput(githubOutputPath, {
      "exit-code": 2,
      "findings-count": 0,
      "new-findings-count": 0,
      "files-scanned": 0,
      "rules-version": "",
      "report-file": "",
      "sarif-file": "",
      "comment-posted": "false"
    });
    return deferExit ? 0 : 2;
  };

  if (!VALID_TARGETS.includes(target)) {
    return failConfig(`Invalid input "target": ${target}`);
  }
  if (!VALID_FAIL_ON.includes(failOn)) {
    return failConfig(`Invalid input "fail-on": ${failOn}`);
  }
  if (!VALID_ACTION_FORMATS.has(format)) {
    return failConfig(`Invalid input "format": ${format}`);
  }
  if (!Number.isInteger(summaryTop) || summaryTop < 1) {
    return failConfig(`Invalid input "summary-top": ${summaryTopRaw}`);
  }

  const eventPayload = readEventPayload(env);
  let onlyPaths = undefined;
  const runtimeWarnings = [];

  if (changedFilesOnly) {
    const resolvedChanges = resolveChangedFiles({
      env,
      cwd,
      scanRoot: targetPath,
      explicitList: explicitChangedFiles,
      eventPayload
    });
    if (resolvedChanges.warning) runtimeWarnings.push(resolvedChanges.warning);
    if (Array.isArray(resolvedChanges.paths)) onlyPaths = resolvedChanges.paths;
  }

  let scanResult;
  try {
    scanResult = scanWorkspacePath(targetPath, {
      target,
      onlyPaths,
      baselinePath: baselineInput ? resolve(cwd, baselineInput) : undefined,
      ignorePath: ignoreInput ? resolve(cwd, ignoreInput) : undefined,
      commitSha: env.GITHUB_SHA || null,
      now: io.now
    });
  } catch (err) {
    const label = err instanceof GuardConfigError ? err.message : `Scan failed: ${err?.message || String(err)}`;
    return failConfig(label);
  }

  // Generate primary report
  let rendered;
  if (format === "sarif") rendered = formatSarifReport(scanResult);
  else if (format === "json") rendered = formatJsonReport(scanResult);
  else if (format === "markdown") rendered = formatMarkdownReport(scanResult);
  else rendered = formatHtmlReport(scanResult);

  mkdirSync(dirname(outputFile), { recursive: true });
  writeFileSync(outputFile, rendered, "utf8");

  // If user requested another primary format AND upload-sarif=true, also write sibling SARIF file
  let sarifFile = format === "sarif" ? outputFile : "";
  if (uploadSarif && format !== "sarif") {
    sarifFile = resolve(cwd, "aipwn-guard.sarif");
    mkdirSync(dirname(sarifFile), { recursive: true });
    writeFileSync(sarifFile, formatSarifReport(scanResult), "utf8");
  }

  // Append Top-N new-findings summary to $GITHUB_STEP_SUMMARY
  const summaryMd = formatMarkdownReport(scanResult, { topN: summaryTop });
  if (githubSummaryPath) {
    mkdirSync(dirname(githubSummaryPath), { recursive: true });
    appendFileSync(githubSummaryPath, `${summaryMd}\n`, "utf8");
  }

  // Emit workflow annotations for new findings (redacted evidence only)
  const newFindings = scanResult.findings.filter((f) => f.state === "new");
  for (const f of newFindings.slice(0, 20)) {
    const level = f.severity === "critical" || f.severity === "high" ? "error" : "warning";
    const line = f.region?.startLine ?? 1;
    stdout(
      `::${level} file=${f.path},line=${line},title=${escapeAnnotation(`${f.ruleId} (${f.legacyCode})`)}::${escapeAnnotation(f.evidence)}\n`
    );
  }

  const exitCode = evaluateExitCode(scanResult, { failOn });

  let commentPosted = false;
  if (commentOnPr) {
    const commentBody = buildPrCommentBody(scanResult, {
      exitCode,
      topN: summaryTop,
      changedOnly: Array.isArray(onlyPaths)
    });
    const commentOutcome = await upsertPrComment({
      env,
      eventPayload,
      body: commentBody,
      token: githubToken,
      fetchImpl: io.fetchImpl
    });
    commentPosted = Boolean(commentOutcome.posted);
    if (commentOutcome.warning) runtimeWarnings.push(commentOutcome.warning);
  }

  for (const warn of [...runtimeWarnings, ...(scanResult.warnings || [])]) {
    stdout(`::warning::${escapeAnnotation(warn)}\n`);
  }

  stdout(
    `AIPwn Guard v${scanResult.guardVersion} (${scanResult.rulesVersion}): scanned ${scanResult.stats.filesScanned} file(s), ` +
      `${scanResult.summary.newCount} new finding(s) (${scanResult.summary.baselineCount} baseline, ${scanResult.summary.suppressedCount} suppressed). ` +
      `Report written to ${outputFile}.\n`
  );

  writeGithubOutput(githubOutputPath, {
    "exit-code": exitCode,
    "findings-count": scanResult.summary.total,
    "new-findings-count": scanResult.summary.newCount,
    "files-scanned": scanResult.stats.filesScanned,
    "rules-version": scanResult.rulesVersion,
    "report-file": outputFile,
    "sarif-file": sarifFile,
    "comment-posted": commentPosted ? "true" : "false"
  });

  return deferExit ? 0 : exitCode;
}
