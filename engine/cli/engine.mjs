/**
 * 100% local offline runtime evaluation engine and sanitized JSONL audit logger.
 *
 * Runs AIPwn's 31 deterministic rules + obfuscation decoding locally with zero
 * network calls and zero secret persistence.
 */

import { appendFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import {
  DETERMINISTIC_RULE_COUNT,
  RULES_VERSION,
  runDeterministicRules,
} from "../core/deterministic-rules.mjs";
import { collectTextFields } from "../core/normalize.mjs";
import { POLICY_VERSION, decide } from "../core/policy-engine.mjs";
import { DEFAULT_GRANTED_CAPABILITIES } from "./adapters.mjs";

/** Construct the strict `type: "action"` input envelope. */
export function buildActionInput(normalizedEvent, grantedCapabilities = DEFAULT_GRANTED_CAPABILITIES) {
  const tool = String(normalizedEvent.tool || normalizedEvent.rawToolName || "unknown_tool").slice(0, 128);
  const userIntent = String(normalizedEvent.userIntent || `Evaluate runtime ${tool} call`).slice(0, 8000);
  const argumentsObj =
    normalizedEvent.arguments !== null &&
    typeof normalizedEvent.arguments === "object" &&
    !Array.isArray(normalizedEvent.arguments)
      ? normalizedEvent.arguments
      : { value: normalizedEvent.arguments ?? null };

  return {
    userIntent,
    proposedAction: {
      tool,
      arguments: argumentsObj,
    },
    grantedCapabilities: Array.isArray(grantedCapabilities)
      ? grantedCapabilities
      : [...DEFAULT_GRANTED_CAPABILITIES],
  };
}

/**
 * Evaluate a normalized tool call locally using deterministic rules and policy.
 */
export async function evaluateToolCall(normalizedEvent, options = {}) {
  const startedAt = performance.now();
  const actionInput = buildActionInput(normalizedEvent, options.grantedCapabilities);

  const textFields = collectTextFields("action", actionInput);
  const localFindings = runDeterministicRules("action", actionInput, textFields);
  const localDecision = decide({ type: "action", findings: localFindings, signals: {} });

  return {
    ...localDecision,
    findings: localFindings,
    signals: {},
    source: "local",
    rulesVersion: RULES_VERSION,
    ruleCount: DETERMINISTIC_RULE_COUNT,
    policyVersion: POLICY_VERSION,
    latencyMs: Math.max(0, Math.round(performance.now() - startedAt)),
  };
}

/**
 * Append sanitized metadata to the local JSONL audit log.
 * Never persists raw commands, file contents, user prompts, or secrets.
 */
export function appendAuditLog(logPath, entry) {
  if (!logPath) return;
  const sanitized = {
    ts: entry.ts || new Date().toISOString(),
    adapter: entry.adapter || "claude-code",
    tool: entry.rawToolName || entry.tool || "unknown_tool",
    normalizedTool: entry.tool || "unknown_tool",
    decision: entry.decision || "allow",
    riskLevel: entry.riskLevel || "none",
    riskCodes: Array.isArray(entry.riskCodes) ? entry.riskCodes : [],
    source: "local",
    latencyMs: typeof entry.latencyMs === "number" ? entry.latencyMs : null,
    rulesVersion: entry.rulesVersion || RULES_VERSION,
  };
  try {
    mkdirSync(dirname(logPath), { recursive: true });
    appendFileSync(logPath, `${JSON.stringify(sanitized)}\n`, "utf8");
  } catch {
    // Best-effort logging must never crash or block an interactive coding session.
  }
}
