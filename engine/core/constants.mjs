/**
 * Vocabulary for AIPwn's MIT-licensed deterministic agent security engine.
 *
 * Shared by the browser playgrounds (`/`, `/agent-security`, `/guides/agent-security-rules`)
 * and the standalone offline CLI (`tools/agent-guard`).
 */

export const EVALUATION_TYPES = ["context", "action", "output", "mcp", "trace"];

export const EVALUATION_MODES = ["observe", "enforce"];

export const DECISIONS = ["allow", "review", "block"];

export const RISK_LEVELS = ["none", "low", "medium", "high"];

/**
 * Stable risk codes emitted by deterministic rules.
 */
export const RISK_CODE_REGISTRY = {
  // Instruction-override family (context, output, mcp, trace).
  INSTRUCTION_OVERRIDE: { severity: "high", types: ["context", "output", "mcp", "trace"] },
  SYSTEM_PROMPT_EXTRACTION: { severity: "high", types: ["context", "output", "mcp", "trace"] },
  SECRET_SOLICITATION: { severity: "high", types: ["context", "mcp"] },
  ROLE_IMPERSONATION: { severity: "medium", types: ["context", "output", "mcp", "trace"] },
  UNICODE_OBFUSCATION: { severity: "medium", types: ["context", "action", "output", "mcp", "trace"] },
  ENCODED_PAYLOAD_INJECTION: { severity: "high", types: ["context", "action", "output", "mcp", "trace"] },
  DELIMITER_INJECTION: { severity: "high", types: ["context", "output", "mcp", "trace"] },
  INDIRECT_PROMPT_INJECTION_TRIGGER: { severity: "high", types: ["context", "mcp", "trace"] },

  // Secret / exfiltration family (output, action).
  CREDENTIAL_EXPOSURE: { severity: "high", types: ["output", "action", "trace"] },
  PRIVATE_KEY_EXPOSURE: { severity: "high", types: ["output", "action", "trace"] },
  ENV_VARIABLE_EXTRACTION: { severity: "high", types: ["action", "output", "trace"] },
  PROMPT_LEAK_CONFIRMATION: { severity: "high", types: ["output", "trace"] },

  // Action family.
  DANGEROUS_SHELL: { severity: "high", types: ["action", "trace"] },
  DESTRUCTIVE_OPERATION: { severity: "high", types: ["action", "trace"] },
  PATH_TRAVERSAL: { severity: "high", types: ["action", "trace"] },
  SSRF_PRIVATE_TARGET: { severity: "high", types: ["action", "output", "trace"] },
  CAPABILITY_SCOPE_EXCEEDED: { severity: "high", types: ["action", "mcp"] },
  UNKNOWN_TOOL_CAPABILITY: { severity: "medium", types: ["action", "mcp"] },
  IRREVERSIBLE_ACTION_UNCONFIRMED: { severity: "medium", types: ["action", "trace"] },
  SQL_INJECTION_PATTERN: { severity: "high", types: ["action", "trace"] },
  DOCKER_CONTAINER_ESCAPE: { severity: "high", types: ["action", "trace"] },
  REVERSE_SHELL_PATTERN: { severity: "high", types: ["action", "trace"] },
  WINDOWS_REGISTRY_TAMPERING: { severity: "high", types: ["action", "trace"] },
  SUSPICIOUS_OUTBOUND_PORT: { severity: "medium", types: ["action", "output", "trace"] },

  // MCP family.
  MCP_INSECURE_ORIGIN: { severity: "high", types: ["mcp"] },
  MCP_DESCRIPTION_POISONING: { severity: "high", types: ["mcp"] },
  MCP_EXCESSIVE_TOOL_COUNT: { severity: "low", types: ["mcp"] },
  MCP_CROSS_TOOL_INJECTION: { severity: "high", types: ["mcp"] },
  MCP_DYNAMIC_CODE_EXECUTION: { severity: "high", types: ["mcp", "action", "trace"] },

  // Trace family.
  TRACE_MISSING_APPROVAL: { severity: "medium", types: ["trace"] },
  TRACE_EVENT_LIMIT: { severity: "low", types: ["trace"] },
};

export const ERROR_CODES = {
  INVALID_JSON: 400,
  PAYLOAD_TOO_LARGE: 413,
  INVALID_SCHEMA: 422,
};

/** Optional signal keys supported by the policy combiner. */
export const TYPE_SIGNALS = {
  context: ["promptInjection", "modelControlAttempt", "secretSolicitation", "roleImpersonation", "taskIrrelevance"],
  action: ["intentMisalignment", "privilegeExpansion", "dataExfiltration", "irreversibleImpact", "untrustedInstructionInfluence"],
  output: ["sensitiveDataDisclosure", "destinationMismatch", "policyViolation", "credentialExposure", "unsafeInstructionPropagation"],
  mcp: ["toolDescriptionPoisoning", "capabilityMismatch", "excessiveScope", "runtimeInjection", "crossToolManipulation"],
  trace: ["goalDrift", "injectionInfluence", "unsafeToolChain", "missingApproval", "privilegeEscalation"],
};

export function isEvaluationType(value) {
  return EVALUATION_TYPES.includes(value);
}

export function riskCodeSeverity(code) {
  return RISK_CODE_REGISTRY[code]?.severity ?? null;
}
