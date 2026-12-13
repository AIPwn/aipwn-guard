/**
 * Markdown formatter for V2 `ScanResult` (reused by CLI `--format markdown`
 * and GitHub Actions `$GITHUB_STEP_SUMMARY`).
 */

function escapeCell(text) {
  return String(text || "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

export function formatMarkdownReport(scanResult, { topN = 0, lang = "en" } = {}) {
  const isZh = lang === "zh";
  const s = scanResult.summary || {};
  const newFindings = (scanResult.findings || []).filter((f) => f.state === "new");
  const displayFindings = topN > 0 ? newFindings.slice(0, topN) : newFindings;

  const lines = [
    isZh ? "### AIPwn Guard 安全扫描报告" : "### AIPwn Guard Security Scan Report",
    "",
    `- **Guard / Rules**: \`v${scanResult.guardVersion}\` · \`${scanResult.rulesVersion}\``,
    `- **${isZh ? "扫描文件" : "Files scanned"}**: ${scanResult.stats?.filesScanned ?? 0} (${isZh ? "跳过" : "skipped"}: ${scanResult.stats?.filesSkipped ?? 0})`,
    `- **${isZh ? "新增风险 (New)" : "New findings"}**: ${s.newCount ?? 0} (Critical: ${s.critical ?? 0}, High: ${s.high ?? 0}, Medium: ${s.medium ?? 0}, Low: ${s.low ?? 0}, Info: ${s.info ?? 0})`,
    `- **${isZh ? "基线 / 忽略" : "Baseline / Suppressed"}**: ${s.baselineCount ?? 0} / ${s.suppressedCount ?? 0}`,
    ""
  ];

  if (displayFindings.length === 0) {
    lines.push(
      isZh
        ? "> 未发现新增安全风险（基线与有效忽略项已排除）。"
        : "> No new security findings detected (baseline and active suppressions excluded)."
    );
  } else {
    lines.push(
      isZh
        ? "| 严重级 | 规则 ID | 位置 | 证据（已脱敏） | 修复建议 |"
        : "| Severity | Rule ID | Location | Evidence (redacted) | Remediation |"
    );
    lines.push("| --- | --- | --- | --- | --- |");
    for (const f of displayFindings) {
      const loc = `${f.path}:${f.region?.startLine ?? 1}`;
      const fix = isZh ? f.remediation?.zh : f.remediation?.en;
      lines.push(
        `| \`${f.severity.toUpperCase()}\` | \`${f.ruleId}\` (\`${f.legacyCode}\`) | \`${escapeCell(loc)}\` | ${escapeCell(f.evidence)} | ${escapeCell(fix)} |`
      );
    }
    if (topN > 0 && newFindings.length > topN) {
      lines.push(
        "",
        isZh
          ? `_仅显示前 ${topN} 条新增风险（共 ${newFindings.length} 条）。_`
          : `_Showing top ${topN} of ${newFindings.length} new findings._`
      );
    }
  }

  if (scanResult.warnings?.length) {
    lines.push("", isZh ? "**警告：**" : "**Warnings:**");
    for (const w of scanResult.warnings) {
      lines.push(`- ${w}`);
    }
  }

  lines.push(
    "",
    isZh
      ? "_由 aipwn-guard 离线生成（默认零上传，密钥已自动脱敏）_"
      : "_Generated offline by aipwn-guard (zero uploads by default, secrets redacted)_"
  );

  return `${lines.join("\n")}\n`;
}
