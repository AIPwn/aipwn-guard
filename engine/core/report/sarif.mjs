/**
 * SARIF 2.1.0 formatter for GitHub Code Scanning (`upload-sarif`) and CI tools.
 * Pure browser-safe ESM, zero dependencies.
 */

import { getFullRuleCatalog } from "../rule-catalog.mjs";
import { GUARD_CORE_VERSION } from "../scan.mjs";

const SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";

function severityToSarifLevel(severity) {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

function severityToSecurityScore(severity) {
  if (severity === "critical") return "9.5";
  if (severity === "high") return "8.0";
  if (severity === "medium") return "5.5";
  if (severity === "low") return "3.0";
  return "1.0";
}

export function buildSarifObject(scanResult) {
  const catalog = getFullRuleCatalog();
  const ruleIndexById = new Map();
  const sarifRules = catalog.map((rule, idx) => {
    ruleIndexById.set(rule.id, idx);
    return {
      id: rule.id,
      name: rule.legacyCode,
      shortDescription: { text: rule.title.en },
      fullDescription: { text: rule.description.en },
      helpUri: rule.references[0] || "https://aipwn.org/agent-security",
      help: {
        text: `${rule.description.en}\n\nRemediation: ${rule.remediation.en}`,
        markdown: `${rule.description.en}\n\n**Remediation:** ${rule.remediation.en}`
      },
      defaultConfiguration: {
        level: severityToSarifLevel(rule.severity)
      },
      properties: {
        tags: ["security", "ai-agent", rule.category, `confidence:${rule.confidence}`],
        precision: rule.confidence,
        "security-severity": severityToSecurityScore(rule.severity)
      }
    };
  });

  const results = (scanResult?.findings || []).map((finding) => {
    const startLine = Math.max(1, Number(finding.region?.startLine) || 1);
    const endLine = Math.max(startLine, Number(finding.region?.endLine) || startLine);
    const entry = {
      ruleId: finding.ruleId,
      ...(ruleIndexById.has(finding.ruleId) ? { ruleIndex: ruleIndexById.get(finding.ruleId) } : {}),
      level: severityToSarifLevel(finding.severity),
      message: {
        text: `${finding.evidence} (${finding.legacyCode}${finding.configPath ? ` · ${finding.configPath}` : ""})`
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: finding.path
            },
            region: {
              startLine,
              endLine
            }
          }
        }
      ],
      partialFingerprints: {
        primaryLocationLineHash: finding.fingerprint
      },
      properties: {
        legacyCode: finding.legacyCode,
        severity: finding.severity,
        confidence: finding.confidence,
        state: finding.state
      }
    };

    if (finding.state === "suppressed") {
      entry.suppressions = [
        {
          kind: "inSource",
          status: "accepted",
          justification: finding.suppression?.reason || "Suppressed via .aipwn/ignore.yml"
        }
      ];
    } else if (finding.state === "baseline") {
      entry.suppressions = [
        {
          kind: "external",
          status: "accepted",
          justification: "Recorded in .aipwn/baseline.json"
        }
      ];
    }

    return entry;
  });

  return {
    $schema: SARIF_SCHEMA,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "AIPwn Guard",
            version: scanResult?.guardVersion || GUARD_CORE_VERSION,
            semanticVersion: scanResult?.guardVersion || GUARD_CORE_VERSION,
            informationUri: "https://aipwn.org",
            rules: sarifRules
          }
        },
        invocations: [
          {
            executionSuccessful: true,
            startTimeUtc: scanResult?.startedAt || new Date().toISOString()
          }
        ],
        results
      }
    ]
  };
}

export function formatSarifReport(scanResult) {
  return `${JSON.stringify(buildSarifObject(scanResult), null, 2)}\n`;
}
