/**
 * Single-file self-contained HTML report formatter for V2 `ScanResult`.
 * Zero external assets, stylesheets, scripts, or network links.
 */

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function severityBadgeClass(sev) {
  if (sev === "critical") return "sev-critical";
  if (sev === "high") return "sev-high";
  if (sev === "medium") return "sev-medium";
  if (sev === "low") return "sev-low";
  return "sev-info";
}

export function formatHtmlReport(scanResult) {
  const s = scanResult.summary || {};
  const findings = scanResult.findings || [];

  const rows = findings.length === 0
    ? `<tr><td colspan="6" class="empty">No deterministic findings detected across ${escapeHtml(scanResult.stats?.filesScanned ?? 0)} scanned file(s).</td></tr>`
    : findings
        .map((f) => {
          const loc = `${f.path}:${f.region?.startLine ?? 1}`;
          return `<tr>
  <td><span class="badge ${severityBadgeClass(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</span></td>
  <td><code>${escapeHtml(f.ruleId)}</code><div class="sub">${escapeHtml(f.legacyCode)}</div></td>
  <td><span class="state state-${escapeHtml(f.state)}">${escapeHtml(f.state)}</span></td>
  <td><code>${escapeHtml(loc)}</code>${f.configPath ? `<div class="sub">${escapeHtml(f.configPath)}</div>` : ""}</td>
  <td>${escapeHtml(f.evidence)}</td>
  <td>${escapeHtml(f.remediation?.en || "")}</td>
</tr>`;
        })
        .join("\n");

  const warningsHtml = scanResult.warnings?.length
    ? `<section class="card warn-box"><h2>Warnings</h2><ul>${scanResult.warnings
        .map((w) => `<li>${escapeHtml(w)}</li>`)
        .join("")}</ul></section>`
    : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AIPwn Guard Security Scan Report</title>
<style>
  :root{--bg:#0b0f14;--panel:#111822;--border:#233042;--ink:#e7edf5;--muted:#8fa1b7;--crit:#ef4444;--high:#f97316;--med:#eab308;--low:#38bdf8;--ok:#22c55e;--mono:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;--sans:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
  *{box-sizing:border-box}
  body{margin:0;padding:24px;background:var(--bg);color:var(--ink);font:14px/1.55 var(--sans)}
  .wrap{max-width:1180px;margin:0 auto}
  header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:baseline;gap:12px;border-bottom:1px solid var(--border);padding-bottom:16px;margin-bottom:20px}
  h1{margin:0;font-size:20px;letter-spacing:-.01em}
  h2{margin:0 0 12px;font-size:15px}
  .meta{color:var(--muted);font:12px/1.5 var(--mono)}
  .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin-bottom:20px}
  .kpi{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px 14px}
  .kpi .val{font:700 22px/1.2 var(--mono)}
  .kpi .lbl{font-size:12px;color:var(--muted);margin-top:4px}
  .card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:16px;margin-bottom:18px;overflow-x:auto}
  table{width:100%;border-collapse:collapse;font-size:13px}
  th,td{text-align:left;padding:10px 10px;border-bottom:1px solid var(--border);vertical-align:top}
  th{font-size:11px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
  code{font:12px/1.4 var(--mono);color:#dbeafe}
  .sub{font:11px/1.3 var(--mono);color:var(--muted);margin-top:2px}
  .badge{display:inline-block;padding:2px 7px;border-radius:4px;font:700 11px/1.3 var(--mono)}
  .sev-critical{background:rgba(239,68,68,.18);color:#fca5a5}
  .sev-high{background:rgba(249,115,22,.18);color:#fdba74}
  .sev-medium{background:rgba(234,179,8,.18);color:#fde047}
  .sev-low{background:rgba(56,189,248,.18);color:#7dd3fc}
  .sev-info{background:rgba(148,163,184,.18);color:#cbd5e1}
  .state{font:11px/1.3 var(--mono);padding:2px 6px;border-radius:4px;border:1px solid var(--border)}
  .state-new{border-color:var(--high);color:#fdba74}
  .state-baseline,.state-suppressed{color:var(--muted)}
  .empty{text-align:center;color:var(--ok);padding:24px}
  .warn-box{border-color:var(--med)}
  footer{color:var(--muted);font-size:12px;margin-top:16px}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>AIPwn Guard Security Scan Report</h1>
      <div class="meta">v${escapeHtml(scanResult.guardVersion)} · rules ${escapeHtml(scanResult.rulesVersion)} · ${escapeHtml(scanResult.startedAt)} · ${escapeHtml(scanResult.durationMs)}ms</div>
    </div>
    <div class="meta">Offline scan · zero uploads · secrets redacted</div>
  </header>

  <section class="kpis">
    <div class="kpi"><div class="val">${escapeHtml(s.critical ?? 0)}</div><div class="lbl">Critical (new)</div></div>
    <div class="kpi"><div class="val">${escapeHtml(s.high ?? 0)}</div><div class="lbl">High (new)</div></div>
    <div class="kpi"><div class="val">${escapeHtml(s.medium ?? 0)}</div><div class="lbl">Medium (new)</div></div>
    <div class="kpi"><div class="val">${escapeHtml(s.low ?? 0)}</div><div class="lbl">Low (new)</div></div>
    <div class="kpi"><div class="val">${escapeHtml(s.baselineCount ?? 0)}</div><div class="lbl">Baseline</div></div>
    <div class="kpi"><div class="val">${escapeHtml(s.suppressedCount ?? 0)}</div><div class="lbl">Suppressed</div></div>
    <div class="kpi"><div class="val">${escapeHtml(scanResult.stats?.filesScanned ?? 0)}</div><div class="lbl">Files Scanned</div></div>
  </section>

  ${warningsHtml}

  <section class="card">
    <h2>Findings (${escapeHtml(findings.length)})</h2>
    <table>
      <thead>
        <tr>
          <th>Severity</th>
          <th>Rule</th>
          <th>State</th>
          <th>Location</th>
          <th>Evidence</th>
          <th>Remediation</th>
        </tr>
      </thead>
      <tbody>
        ${rows}
      </tbody>
    </table>
  </section>

  <footer>Generated 100% locally offline by AIPwn Guard (MIT).</footer>
</div>
</body>
</html>
`;
}
