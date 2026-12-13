import { ERROR_CODES } from "./constants.mjs";

/**
 * Single error type for the Agent Security API. Routes map it to the HTTP
 * contract; `details` carries field paths and issue kinds only, never input
 * values.
 */
export class AgentSecurityError extends Error {
  constructor(message, { code, details = [] } = {}) {
    super(message);
    this.name = "AgentSecurityError";
    this.code = code;
    this.status = ERROR_CODES[code] ?? 500;
    this.details = details;
  }

  toJSON() {
    const body = { ok: false, error: this.message, code: this.code };
    if (this.details.length > 0) body.details = this.details;
    return body;
  }
}

export function schemaIssue(path, issue) {
  return { path, issue };
}
