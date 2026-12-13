/**
 * Coding-agent hook adapters and tool/capability normalization for AIPwn Runtime Guard.
 *
 * Translates agent-specific hook payloads (Claude Code PreToolUse, plus Cursor
 * and Codex shapes) into AIPwn's closed `action` evaluation schema, and maps
 * decisions back into each harness's native response format without leaking raw
 * arguments or secret literals.
 */

export const GUARD_VERSION = "0.7.0";

export const DEFAULT_GRANTED_CAPABILITIES = Object.freeze([
  "shell.exec",
  "fs.read",
  "fs.write",
  "fs.list",
  "net.request",
  "web.search",
  "records.read",
]);

const TOOL_NAME_MAP = new Map([
  ["bash", "bash"],
  ["sh", "bash"],
  ["shell", "bash"],
  ["run_command", "bash"],
  ["execute_command", "bash"],
  ["terminal", "bash"],
  ["cmd", "bash"],
  ["powershell", "bash"],
  ["read", "read_file"],
  ["read_file", "read_file"],
  ["view_file", "read_file"],
  ["write", "write_file"],
  ["edit", "write_file"],
  ["multiedit", "write_file"],
  ["notebookedit", "write_file"],
  ["write_file", "write_file"],
  ["edit_file", "write_file"],
  ["glob", "glob"],
  ["grep", "glob"],
  ["ls", "glob"],
  ["list_dir", "glob"],
  ["webfetch", "web_fetch"],
  ["web_fetch", "web_fetch"],
  ["fetch_url", "web_fetch"],
  ["websearch", "web_search"],
  ["web_search", "web_search"],
]);

/**
 * Normalize coding-agent tool names onto AIPwn deterministic capability names.
 * Unknown or MCP-namespaced tools retain their original identifier.
 */
export function normalizeToolName(rawName) {
  const trimmed = typeof rawName === "string" ? rawName.trim() : "";
  if (!trimmed) return "unknown_tool";
  const mapped = TOOL_NAME_MAP.get(trimmed.toLowerCase());
  return mapped || trimmed;
}

/** Ensure `proposedAction.arguments` is always a plain object per the evaluation schema. */
export function normalizeToolArguments(rawArgs) {
  if (rawArgs !== null && typeof rawArgs === "object" && !Array.isArray(rawArgs)) {
    return rawArgs;
  }
  if (rawArgs === undefined || rawArgs === null) {
    return {};
  }
  return { value: rawArgs };
}

/**
 * Parse and normalize stdin JSON from a coding-agent PreToolUse hook.
 * Returns `{ valid: true, ... }` or `{ valid: false, error }`.
 */
export function parseHookPayload(rawText, adapter = "claude-code") {
  let payload;
  try {
    payload = JSON.parse(String(rawText || ""));
  } catch {
    return { valid: false, error: "INVALID_JSON" };
  }
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
    return { valid: false, error: "EXPECTED_OBJECT" };
  }

  const rawToolName = String(payload.tool_name ?? payload.tool ?? payload.name ?? "").trim();
  if (!rawToolName) {
    return { valid: false, error: "MISSING_TOOL_NAME" };
  }

  const rawArgs = payload.tool_input ?? payload.arguments ?? payload.input;
  const rawIntent = payload.userIntent ?? payload.user_intent ?? payload.intent ?? payload.prompt;
  const fallbackIntent = `Evaluate runtime ${rawToolName} call (${adapter})`;
  const userIntent = (typeof rawIntent === "string" && rawIntent.trim() ? rawIntent.trim() : fallbackIntent).slice(
    0,
    8000,
  );

  return {
    valid: true,
    adapter,
    rawToolName,
    tool: normalizeToolName(rawToolName),
    arguments: normalizeToolArguments(rawArgs),
    userIntent,
    sessionId: typeof payload.session_id === "string" ? payload.session_id : null,
    hookEventName: typeof payload.hook_event_name === "string" ? payload.hook_event_name : "PreToolUse",
    cwd: typeof payload.cwd === "string" ? payload.cwd : null,
  };
}

/**
 * Distinguish real review-worthy rules from benign unknown-tool notices so
 * third-party MCP tools do not trigger confirmation prompts on every call.
 */
export function isActionableReview(result, { askOnReview = false } = {}) {
  if (askOnReview) return true;
  const codes = Array.isArray(result?.riskCodes) ? result.riskCodes : [];
  if (codes.some((code) => code !== "UNKNOWN_TOOL_CAPABILITY")) {
    return true;
  }
  const reasons = Array.isArray(result?.reasons) ? result.reasons : [];
  if (reasons.some((reason) => reason !== "rule:UNKNOWN_TOOL_CAPABILITY" && reason !== "no_signal_above_threshold")) {
    return true;
  }
  return false;
}

/** Build a human-readable decision reason containing no raw input literals or secrets. */
export function formatSanitizedReason(rawToolName, result, actionLabel = "blocked") {
  const codes = (Array.isArray(result?.riskCodes) ? result.riskCodes : []).filter(
    (code) => code !== "UNKNOWN_TOOL_CAPABILITY",
  );
  const displayCodes = codes.length > 0 ? codes : result?.riskCodes || [];
  const findings = Array.isArray(result?.findings) ? result.findings : [];
  const primaryFinding = findings.find((f) => f.code !== "UNKNOWN_TOOL_CAPABILITY") || findings[0];
  const detail = primaryFinding?.reason || "Deterministic rule matched.";
  const codeText = displayCodes.length > 0 ? ` [${displayCodes.join(", ")}]` : "";
  return `AIPwn ${actionLabel} ${rawToolName}${codeText}: ${detail} (local)`;
}

/**
 * Map AIPwn evaluation outcome into the native hook JSON output for the adapter.
 * Returns `null` when Claude Code should allow the call silently without output.
 */
export function formatHookOutput(adapter, normalizedEvent, result, options = {}) {
  const decision = result?.decision || "allow";
  const actionableReview = decision === "review" && isActionableReview(result, options);

  if (adapter === "claude-code") {
    if (decision === "block") {
      return {
        hookSpecificOutput: {
          hookEventName: normalizedEvent?.hookEventName || "PreToolUse",
          permissionDecision: "deny",
          permissionDecisionReason: formatSanitizedReason(normalizedEvent.rawToolName, result, "blocked"),
        },
      };
    }
    if (actionableReview) {
      return {
        hookSpecificOutput: {
          hookEventName: normalizedEvent?.hookEventName || "PreToolUse",
          permissionDecision: "ask",
          permissionDecisionReason: formatSanitizedReason(normalizedEvent.rawToolName, result, "flagged"),
        },
      };
    }
    return null;
  }

  // Cursor / Codex adapters emit structured decision envelopes uniformly.
  const mappedDecision = decision === "block" ? "deny" : actionableReview ? "ask" : "allow";
  const reason =
    mappedDecision === "allow"
      ? "No deterministic security risk detected."
      : formatSanitizedReason(
          normalizedEvent.rawToolName,
          result,
          mappedDecision === "deny" ? "blocked" : "flagged",
        );

  return {
    decision: mappedDecision,
    reason,
    riskCodes: Array.isArray(result?.riskCodes) ? result.riskCodes : [],
    riskLevel: result?.riskLevel || "none",
    source: "local",
  };
}
