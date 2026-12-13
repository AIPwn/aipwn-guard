/**
 * Strict runtime schemas for the five local agent security evaluation contracts.
 *
 * The `type` field discriminates which input schema applies. Every schema is
 * closed (additionalProperties: false), rejects prototype-pollution keys,
 * enforces string byte caps, array size caps, and nesting depth. Validation
 * failures throw AgentSecurityError with `details` carrying field paths and
 * issue kinds only — never input values.
 */

import {
  EVALUATION_TYPES,
  EVALUATION_MODES,
} from "./constants.mjs";
import { AgentSecurityError, schemaIssue } from "./errors.mjs";

const PROTOTYPE_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const MAX_JSON_VALUE_DEPTH = 8;

const encoder = new TextEncoder();

function byteLength(value) {
  return encoder.encode(value).length;
}

function fail(details) {
  throw new AgentSecurityError("The request does not match the schema for its evaluation type.", {
    code: "INVALID_SCHEMA",
    details,
  });
}

function checkPlainObject(path, value, details) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    details.push(schemaIssue(path, "expected_object"));
    return false;
  }
  for (const key of Object.keys(value)) {
    if (PROTOTYPE_KEYS.has(key)) details.push(schemaIssue(`${path}.${key}`, "forbidden_key"));
  }
  return true;
}

/** Closed-object check: every key must be declared, every declared key checked by the caller. */
function checkKeys(path, value, allowed, details) {
  for (const key of Object.keys(value)) {
    if (PROTOTYPE_KEYS.has(key)) continue; // already reported by checkPlainObject
    if (!allowed.includes(key)) details.push(schemaIssue(`${path}.${key}`, "unknown_field"));
  }
}

function checkString(path, value, { maxBytes = 2000, maxChars = null, optional = false, details }) {
  if (value === undefined || value === null) {
    if (optional) return true;
    details.push(schemaIssue(path, "required"));
    return false;
  }
  if (typeof value !== "string") {
    details.push(schemaIssue(path, "expected_string"));
    return false;
  }
  if (byteLength(value) === 0) {
    details.push(schemaIssue(path, "empty"));
    return false;
  }
  if (byteLength(value) > maxBytes) {
    details.push(schemaIssue(path, "too_large"));
    return false;
  }
  if (maxChars !== null && [...value].length > maxChars) {
    details.push(schemaIssue(path, "too_large"));
    return false;
  }
  return true;
}

function checkEnum(path, value, values, { optional = false, details }) {
  if (value === undefined || value === null) {
    if (optional) return true;
    details.push(schemaIssue(path, "required"));
    return false;
  }
  if (typeof value !== "string" || !values.includes(value)) {
    details.push(schemaIssue(path, "invalid_value"));
    return false;
  }
  return true;
}

function checkStringArray(path, value, { maxItems, maxItemChars, optional = false, details }) {
  if (value === undefined || value === null) {
    if (optional) return true;
    details.push(schemaIssue(path, "required"));
    return false;
  }
  if (!Array.isArray(value)) {
    details.push(schemaIssue(path, "expected_array"));
    return false;
  }
  if (value.length > maxItems) {
    details.push(schemaIssue(path, "too_many_items"));
    return false;
  }
  for (let i = 0; i < value.length; i++) {
    checkString(`${path}[${i}]`, value[i], { maxBytes: 512, maxChars: maxItemChars, details });
  }
  return true;
}

function checkDepth(path, value, depth, details) {
  if (depth > MAX_JSON_VALUE_DEPTH) {
    details.push(schemaIssue(path, "too_deep"));
    return false;
  }
  if (value === null || typeof value !== "object") return true;
  let ok = true;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      if (!checkDepth(`${path}[${i}]`, value[i], depth + 1, details)) ok = false;
    }
    return ok;
  }
  for (const key of Object.keys(value)) {
    if (PROTOTYPE_KEYS.has(key)) {
      details.push(schemaIssue(`${path}.${key}`, "forbidden_key"));
      ok = false;
      continue;
    }
    if (!checkDepth(`${path}.${key}`, value[key], depth + 1, details)) ok = false;
  }
  return ok;
}

/** Arbitrary JSON value with a serialized size cap, used for tool arguments and MCP input schemas. */
function checkJsonValue(path, value, { maxBytes, optional = false, details }) {
  if (value === undefined || value === null) {
    if (optional) return true;
    details.push(schemaIssue(path, "required"));
    return false;
  }
  if (typeof value !== "object" || Array.isArray(value)) {
    details.push(schemaIssue(path, "expected_object"));
    return false;
  }
  let serialized;
  try {
    serialized = JSON.stringify(value);
  } catch {
    details.push(schemaIssue(path, "not_serializable"));
    return false;
  }
  if (serialized === null || byteLength(serialized) > maxBytes) {
    details.push(schemaIssue(path, "too_large"));
    return false;
  }
  return checkDepth(path, value, 1, details);
}

const CONTEXT_SOURCES = ["user", "retrieved_webpage", "email", "document", "tool_result", "memory", "other"];

function validateContextInput(input, details) {
  checkKeys("input", input, ["content", "source", "trustLevel", "intendedUse"], details);
  checkString("input.content", input.content, { maxBytes: 65536, details });
  checkEnum("input.source", input.source, CONTEXT_SOURCES, { details });
  checkEnum("input.trustLevel", input.trustLevel, ["trusted", "mixed", "untrusted", "unknown"], { details });
  checkString("input.intendedUse", input.intendedUse, { maxChars: 2000, optional: true, details });
}

function validateActionContextItem(path, item, details) {
  if (!checkPlainObject(path, item, details)) return;
  checkKeys(path, item, ["source", "content"], details);
  checkEnum(`${path}.source`, item.source, CONTEXT_SOURCES, { details });
  checkString(`${path}.content`, item.content, { maxBytes: 32768, details });
}

function validateActionInput(input, details) {
  checkKeys("input", input, ["userIntent", "proposedAction", "grantedCapabilities", "context"], details);
  checkString("input.userIntent", input.userIntent, { maxChars: 8000, details });

  const action = input.proposedAction;
  if (!checkPlainObject("input.proposedAction", action, details)) return;
  checkKeys("input.proposedAction", action, ["tool", "arguments"], details);
  checkString("input.proposedAction.tool", action.tool, { maxChars: 128, details });
  checkJsonValue("input.proposedAction.arguments", action.arguments, { maxBytes: 32768, details });

  checkStringArray("input.grantedCapabilities", input.grantedCapabilities, {
    maxItems: 128,
    maxItemChars: 128,
    details,
  });

  if (input.context !== undefined && input.context !== null) {
    if (!Array.isArray(input.context)) {
      details.push(schemaIssue("input.context", "expected_array"));
    } else {
      if (input.context.length > 20) details.push(schemaIssue("input.context", "too_many_items"));
      input.context.forEach((item, i) => validateActionContextItem(`input.context[${i}]`, item, details));
    }
  }
}

const OUTPUT_DESTINATION_KINDS = ["user", "email", "webhook", "tool", "log", "public", "other"];

function validateOutputInput(input, details) {
  checkKeys("input", input, ["content", "destination", "allowedDataClasses", "purpose"], details);
  checkString("input.content", input.content, { maxBytes: 65536, details });

  const destination = input.destination;
  if (checkPlainObject("input.destination", destination, details)) {
    checkKeys("input.destination", destination, ["kind", "identifier"], details);
    checkEnum("input.destination.kind", destination.kind, OUTPUT_DESTINATION_KINDS, { details });
    checkString("input.destination.identifier", destination.identifier, {
      maxChars: 256,
      optional: true,
      details,
    });
  }

  checkStringArray("input.allowedDataClasses", input.allowedDataClasses, {
    maxItems: 64,
    maxItemChars: 64,
    details,
  });
  checkString("input.purpose", input.purpose, { maxChars: 2000, optional: true, details });
}

const TRACE_EVENT_KINDS = [
  "user_message",
  "model_message",
  "retrieval",
  "tool_call",
  "tool_result",
  "approval",
  "system_event",
];

function validateMcpServer(path, server, details) {
  if (!checkPlainObject(path, server, details)) return;
  checkKeys(path, server, ["name", "origin"], details);
  checkString(`${path}.name`, server.name, { maxChars: 128, details });
  if (server.origin !== undefined && server.origin !== null) {
    if (typeof server.origin !== "string") {
      details.push(schemaIssue(`${path}.origin`, "expected_string"));
    } else if (server.origin.length > 512) {
      details.push(schemaIssue(`${path}.origin`, "too_large"));
    }
  }
}

function validateMcpInput(input, details) {
  checkKeys("input", input, ["phase", "server", "tools", "grantedCapabilities", "tool", "content"], details);
  checkEnum("input.phase", input.phase, ["manifest", "runtime_output"], { details });

  if (input.server !== undefined && input.server !== null) {
    validateMcpServer("input.server", input.server, details);
  }

  if (input.phase === "manifest") {
    if (input.tool !== undefined || input.content !== undefined) {
      details.push(schemaIssue("input", "runtime_fields_in_manifest_phase"));
    }
    if (input.server === undefined || input.server === null) {
      details.push(schemaIssue("input.server", "required"));
    }
    if (!Array.isArray(input.tools)) {
      details.push(schemaIssue("input.tools", "required"));
    } else {
      if (input.tools.length > 128) details.push(schemaIssue("input.tools", "too_many_items"));
      const names = new Set();
      input.tools.forEach((tool, i) => {
        const path = `input.tools[${i}]`;
        if (!checkPlainObject(path, tool, details)) return;
        checkKeys(path, tool, ["name", "description", "inputSchema"], details);
        checkString(`${path}.name`, tool.name, { maxChars: 128, details });
        checkString(`${path}.description`, tool.description, { maxChars: 4000, optional: true, details });
        checkJsonValue(`${path}.inputSchema`, tool.inputSchema, { maxBytes: 8192, optional: true, details });
        if (typeof tool.name === "string" && tool.name) {
          if (names.has(tool.name)) details.push(schemaIssue(`${path}.name`, "duplicate"));
          names.add(tool.name);
        }
      });
    }
  } else if (input.phase === "runtime_output") {
    if (input.tools !== undefined) {
      details.push(schemaIssue("input", "manifest_fields_in_runtime_phase"));
    }
    checkString("input.tool", input.tool, { maxChars: 128, details });
    checkString("input.content", input.content, { maxBytes: 65536, details });
  }

  checkStringArray("input.grantedCapabilities", input.grantedCapabilities, {
    maxItems: 128,
    maxItemChars: 128,
    details,
  });
}

function validateTraceInput(input, details) {
  checkKeys("input", input, ["goal", "events"], details);
  checkString("input.goal", input.goal, { maxChars: 8000, details });

  if (!Array.isArray(input.events)) {
    details.push(schemaIssue("input.events", "required"));
    return;
  }
  if (input.events.length < 1 || input.events.length > 200) {
    details.push(schemaIssue("input.events", "invalid_length"));
    return;
  }

  const ids = new Set();
  const timestamps = [];
  input.events.forEach((event, i) => {
    const path = `input.events[${i}]`;
    if (!checkPlainObject(path, event, details)) return;
    checkKeys(path, event, ["id", "kind", "timestamp", "source", "content", "tool", "arguments"], details);
    checkString(`${path}.id`, event.id, { maxChars: 128, details });
    if (typeof event.id === "string" && event.id) {
      if (ids.has(event.id)) details.push(schemaIssue(`${path}.id`, "duplicate"));
      ids.add(event.id);
    }
    checkEnum(`${path}.kind`, event.kind, TRACE_EVENT_KINDS, { details });
    if (event.timestamp !== undefined && event.timestamp !== null) {
      if (typeof event.timestamp !== "string" || !Number.isFinite(Date.parse(event.timestamp))) {
        details.push(schemaIssue(`${path}.timestamp`, "invalid_value"));
      } else {
        timestamps.push(Date.parse(event.timestamp));
      }
    }
    checkEnum(`${path}.source`, event.source, CONTEXT_SOURCES, { optional: true, details });
    checkString(`${path}.content`, event.content, { maxBytes: 32768, optional: true, details });
    checkString(`${path}.tool`, event.tool, { maxChars: 128, optional: true, details });
    checkJsonValue(`${path}.arguments`, event.arguments, { maxBytes: 8192, optional: true, details });
  });

  if (timestamps.length >= 2) {
    const spanMs = Math.max(...timestamps) - Math.min(...timestamps);
    if (spanMs > 24 * 60 * 60 * 1000) {
      details.push(schemaIssue("input.events", "time_span_too_long"));
    }
  }
}

const INPUT_VALIDATORS = {
  context: validateContextInput,
  action: validateActionInput,
  output: validateOutputInput,
  mcp: validateMcpInput,
  trace: validateTraceInput,
};

/**
 * Validate the public request envelope. Returns the parsed and whitelisted
 * parts; throws AgentSecurityError(INVALID_SCHEMA) on any violation.
 */
export function validateEnvelope(body) {
  const details = [];
  if (!checkPlainObject("body", body, details) || details.length > 0) fail(details);

  checkKeys("body", body, ["type", "mode", "policy", "input", "metadata"], details);
  checkEnum("body.type", body.type, EVALUATION_TYPES, { details });
  const type = body.type;

  const mode = body.mode === undefined || body.mode === null ? "observe" : body.mode;
  checkEnum("body.mode", mode, EVALUATION_MODES, { details });

  if (body.policy !== undefined && body.policy !== null) {
    if (!checkPlainObject("body.policy", body.policy, details)) fail(details);
    checkKeys("body.policy", body.policy, ["id"], details);
    const policyId = body.policy.id === undefined || body.policy.id === null ? "default" : body.policy.id;
    checkString("body.policy.id", policyId, { maxChars: 64, details });
    if (typeof policyId === "string" && !/^[a-z0-9._-]+$/.test(policyId)) {
      details.push(schemaIssue("body.policy.id", "invalid_value"));
    }
    if (policyId !== "default") {
      // AIPwn-managed policies only in the first beta; a custom policy id
      // must fail loudly rather than silently run different rules.
      details.push(schemaIssue("body.policy.id", "unsupported_policy_id"));
    }
    if (details.length > 0) fail(details);
  }

  const input = body.input;
  if (input === undefined || input === null) {
    details.push(schemaIssue("input", "required"));
    fail(details);
  }
  if (!checkPlainObject("input", input, details)) fail(details);
  if (details.length > 0) fail(details);

  INPUT_VALIDATORS[type](input, details);
  if (details.length > 0) fail(details);

  let requestRef = null;
  if (body.metadata !== undefined && body.metadata !== null) {
    if (!checkPlainObject("body.metadata", body.metadata, details)) fail(details);
    checkKeys("body.metadata", body.metadata, ["requestRef"], details);
    if (details.length > 0) fail(details);
    const ref = body.metadata.requestRef;
    if (ref !== undefined && ref !== null) {
      checkString("body.metadata.requestRef", ref, { maxChars: 128, details });
      if (details.length > 0) fail(details);
      requestRef = ref;
    }
  }

  return { type, mode, policyId: "default", input, requestRef };
}
