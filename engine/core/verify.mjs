/**
 * Workflow 08: Remediation Verification Engine.
 *
 * Compares a pre-remediation `ScanResult` against a post-remediation
 * `ScanResult` using stable line-independent fingerprints and classifies
 * outcomes strictly as:
 *   - "Resolved"
 *   - "Partially Resolved"
 *   - "Still Detected"
 *   - "Not Verifiable"
 *
 * Strictly browser-safe ESM (zero `node:*` imports).
 */

function extractActiveFindings(report) {
  if (!report || typeof report !== "object" || !Array.isArray(report.findings)) {
    return null;
  }
  return report.findings.filter((f) => f && f.state !== "suppressed" && f.state !== "baseline");
}

function summarizeFinding(f) {
  return {
    ruleId: f.ruleId,
    legacyCode: f.legacyCode,
    fingerprint: f.fingerprint,
    path: f.path,
    line: f.region?.startLine ?? 1,
    severity: f.severity,
    evidence: f.evidence
  };
}

/**
 * Compare before & after ScanResult objects and produce a structured
 * remediation verification report.
 */
export function verifyRemediation(beforeReport, afterReport) {
  const beforeActive = extractActiveFindings(beforeReport);
  const afterActive = extractActiveFindings(afterReport);

  if (!beforeActive || !afterActive) {
    return {
      schemaVersion: "1.0",
      status: "Not Verifiable",
      reason: "Before or after scan report is missing or malformed.",
      beforeCount: beforeActive ? beforeActive.length : 0,
      afterCount: afterActive ? afterActive.length : 0,
      resolved: [],
      stillDetected: [],
      newlyIntroduced: []
    };
  }

  if (beforeActive.length === 0) {
    const newlyIntroduced = afterActive.map(summarizeFinding);
    return {
      schemaVersion: "1.0",
      status: newlyIntroduced.length > 0 ? "Still Detected" : "Not Verifiable",
      reason:
        newlyIntroduced.length > 0
          ? "No prior findings existed, but new findings were detected in the re-scan."
          : "Baseline report had 0 active findings to verify.",
      beforeCount: 0,
      afterCount: afterActive.length,
      resolved: [],
      stillDetected: [],
      newlyIntroduced
    };
  }

  if ((afterReport.stats?.filesScanned ?? 0) === 0) {
    return {
      schemaVersion: "1.0",
      status: "Not Verifiable",
      reason: "Post-fix scan visited 0 agent-surface files; target path may be empty or unreadable.",
      beforeCount: beforeActive.length,
      afterCount: afterActive.length,
      resolved: [],
      stillDetected: beforeActive.map(summarizeFinding),
      newlyIntroduced: []
    };
  }

  const beforeMap = new Map(beforeActive.map((f) => [f.fingerprint, f]));
  const afterMap = new Map(afterActive.map((f) => [f.fingerprint, f]));

  const resolved = [];
  const stillDetected = [];
  const newlyIntroduced = [];

  for (const [fp, item] of beforeMap.entries()) {
    if (afterMap.has(fp)) stillDetected.push(summarizeFinding(afterMap.get(fp)));
    else resolved.push(summarizeFinding(item));
  }

  for (const [fp, item] of afterMap.entries()) {
    if (!beforeMap.has(fp)) newlyIntroduced.push(summarizeFinding(item));
  }

  let status = "Still Detected";
  if (stillDetected.length === 0 && newlyIntroduced.length === 0) {
    status = "Resolved";
  } else if (resolved.length > 0) {
    status = "Partially Resolved";
  }

  return {
    schemaVersion: "1.0",
    status,
    beforeRulesVersion: beforeReport.rulesVersion || null,
    afterRulesVersion: afterReport.rulesVersion || null,
    beforeCount: beforeActive.length,
    afterCount: afterActive.length,
    resolved,
    stillDetected,
    newlyIntroduced
  };
}

export function formatVerificationText(v) {
  const lines = [
    `AIPwn Guard Remediation Verification · Status: ${v.status}`,
    `Before: ${v.beforeCount} active · After: ${v.afterCount} active · Resolved: ${v.resolved.length} · Still Detected: ${v.stillDetected.length} · Newly Introduced: ${v.newlyIntroduced.length}`
  ];
  if (v.reason) lines.push(`Note: ${v.reason}`);
  if (v.resolved.length > 0) {
    lines.push("", "Resolved:");
    for (const f of v.resolved) lines.push(`  [FIXED] ${f.ruleId} · ${f.path}:${f.line}`);
  }
  if (v.stillDetected.length > 0) {
    lines.push("", "Still Detected:");
    for (const f of v.stillDetected) lines.push(`  [${String(f.severity || "high").toUpperCase()}] ${f.ruleId} · ${f.path}:${f.line}`);
  }
  if (v.newlyIntroduced.length > 0) {
    lines.push("", "Newly Introduced:");
    for (const f of v.newlyIntroduced) lines.push(`  [NEW/${String(f.severity || "high").toUpperCase()}] ${f.ruleId} · ${f.path}:${f.line}`);
  }
  return `${lines.join("\n")}\n`;
}

export function formatVerificationMarkdown(v) {
  const lines = [
    `### AIPwn Guard Verification — **${v.status}**`,
    "",
    `- **Before**: ${v.beforeCount} active finding(s)`,
    `- **After**: ${v.afterCount} active finding(s)`,
    `- **Resolved**: ${v.resolved.length} · **Still Detected**: ${v.stillDetected.length} · **Newly Introduced**: ${v.newlyIntroduced.length}`
  ];
  if (v.reason) lines.push(`- **Note**: ${v.reason}`);
  if (v.resolved.length > 0) {
    lines.push("", "#### Resolved", ...v.resolved.map((f) => `- \`${f.ruleId}\` · \`${f.path}:${f.line}\``));
  }
  if (v.stillDetected.length > 0) {
    lines.push("", "#### Still Detected", ...v.stillDetected.map((f) => `- [\`${String(f.severity).toUpperCase()}\`] \`${f.ruleId}\` · \`${f.path}:${f.line}\``));
  }
  if (v.newlyIntroduced.length > 0) {
    lines.push("", "#### Newly Introduced", ...v.newlyIntroduced.map((f) => `- [\`${String(f.severity).toUpperCase()}\`] \`${f.ruleId}\` · \`${f.path}:${f.line}\``));
  }
  lines.push("", "_Note: Static verification confirms deterministic findings only and does not prove absence of semantic or runtime vulnerabilities._");
  return `${lines.join("\n")}\n`;
}
