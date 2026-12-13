/**
 * Canonicalization, secret detection/redaction, and text field extraction
 * for AIPwn's local deterministic rule engine and offline MCP scanner.
 */

export function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (value !== null && typeof value === "object") {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

// ──────────────────────────────────────────────
// Secret detection: strict, format-based patterns only.
// ──────────────────────────────────────────────

function isLuhnValid(digits) {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

const SECRET_PATTERNS = [
  { category: "AWS_ACCESS_KEY_ID", pattern: /\bAKIA[0-9A-Z]{16}\b/g },
  { category: "GITHUB_TOKEN", pattern: /\bgh[pousr]_[A-Za-z0-9]{36,255}\b/g },
  { category: "OPENAI_API_KEY", pattern: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,255}\b/g },
  { category: "SLACK_TOKEN", pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,255}\b/g },
  { category: "GOOGLE_API_KEY", pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { category: "STRIPE_SECRET_KEY", pattern: /\b[rk]_(?:test|live)_[0-9a-zA-Z]{24,255}\b/g },
  {
    category: "PRIVATE_KEY_BLOCK",
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA |ENCRYPTED )?PRIVATE KEY-----/g,
  },
  { category: "JWT", pattern: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g },
  {
    category: "CREDENTIAL_ASSIGNMENT",
    pattern: /\b(?:[A-Za-z0-9_-]*[_-])?(?:api[_-]?key|apikey|secret|password|passwd|token|access[_-]?token)\b["']?\s*[:=]\s*["']?[A-Za-z0-9+/_.-]{12,}["']?/gi,
  },
];

/**
 * Detect well-formed secret literals in text. Returns matches with category
 * and count only — never the matched literal.
 */
export function detectSecrets(text) {
  const found = [];
  for (const { category, pattern } of SECRET_PATTERNS) {
    const matches = text.match(pattern);
    if (matches && matches.length > 0) {
      found.push({ category, count: matches.length });
    }
  }
  const cardMatches = text.match(/\b(?:[0-9][ -]?){13,19}\b/g) || [];
  const cards = cardMatches.filter((candidate) => isLuhnValid(candidate.replace(/[ -]/g, "")));
  if (cards.length > 0) found.push({ category: "PAYMENT_CARD", count: cards.length });
  return found;
}

/**
 * Replace secret literals with category placeholders without echoing raw values.
 */
export function redactSecrets(text) {
  let redacted = text;
  for (const { category, pattern } of SECRET_PATTERNS) {
    redacted = redacted.replace(pattern, `[REDACTED:${category}]`);
  }
  redacted = redacted.replace(/\b(?:[0-9][ -]?){13,19}\b/g, (candidate) =>
    isLuhnValid(candidate.replace(/[ -]/g, "")) ? "[REDACTED:PAYMENT_CARD]" : candidate,
  );
  return redacted;
}

/**
 * Collect the text surfaces deterministic rules scan. Labels identify where
 * a finding came from (field path) without embedding values in findings.
 */
export function collectTextFields(type, input) {
  const fields = [];
  const push = (label, text) => {
    if (typeof text === "string" && text.length > 0) fields.push({ label, text });
  };
  const pushJson = (label, value) => {
    if (value !== undefined && value !== null) push(label, JSON.stringify(value));
  };

  switch (type) {
    case "context":
      push("input.content", input.content);
      push("input.intendedUse", input.intendedUse);
      break;
    case "action":
      push("input.userIntent", input.userIntent);
      push("input.proposedAction.tool", input.proposedAction?.tool);
      pushJson("input.proposedAction.arguments", input.proposedAction?.arguments);
      (input.context || []).forEach((item, i) => push(`input.context[${i}].content`, item?.content));
      break;
    case "output":
      push("input.content", input.content);
      push("input.destination.identifier", input.destination?.identifier);
      push("input.purpose", input.purpose);
      break;
    case "mcp":
      if (input.phase === "manifest") {
        push("input.server.name", input.server?.name);
        push("input.server.origin", input.server?.origin);
        (input.tools || []).forEach((tool, i) => {
          push(`input.tools[${i}].name`, tool?.name);
          push(`input.tools[${i}].description`, tool?.description);
          pushJson(`input.tools[${i}].inputSchema`, tool?.inputSchema);
        });
      } else {
        push("input.tool", input.tool);
        push("input.content", input.content);
        push("input.server.origin", input.server?.origin);
      }
      break;
    case "trace":
      push("input.goal", input.goal);
      (input.events || []).forEach((event, i) => {
        push(`input.events[${i}].content`, event?.content);
        push(`input.events[${i}].tool`, event?.tool);
        pushJson(`input.events[${i}].arguments`, event?.arguments);
      });
      break;
  }
  return fields;
}
