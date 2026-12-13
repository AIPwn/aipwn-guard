/**
 * Zero-dependency, browser-safe JSONC (JSON with Comments & trailing commas)
 * parser for `.vscode/tasks.json`, `.vscode/mcp.json`, `devcontainer.json`,
 * `opencode.jsonc`, and `.gemini/settings.json`.
 *
 * Uses a character-level lexical state machine so `//` or `/*` inside string
 * literals (such as `"https://example.com/*"` or glob patterns) are never
 * corrupted, and line breaks are preserved so syntax error line numbers match.
 */

export function stripJsonCommentsAndTrailingCommas(raw) {
  const src = String(raw || "");
  const chars = [];
  const len = src.length;
  let inString = false;
  let escaped = false;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = 0; i < len; i += 1) {
    const ch = src[i];
    const next = i + 1 < len ? src[i + 1] : "";

    if (inLineComment) {
      if (ch === "\n" || ch === "\r") {
        inLineComment = false;
        chars.push(ch);
      }
      continue;
    }

    if (inBlockComment) {
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        i += 1;
      } else if (ch === "\n" || ch === "\r") {
        chars.push(ch);
      }
      continue;
    }

    if (inString) {
      chars.push(ch);
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      chars.push(ch);
      continue;
    }

    if (ch === "/" && next === "/") {
      inLineComment = true;
      i += 1;
      continue;
    }

    if (ch === "/" && next === "*") {
      inBlockComment = true;
      i += 1;
      continue;
    }

    chars.push(ch);
  }

  // Second pass: remove trailing commas outside strings when followed only by whitespace before } or ]
  const commentFree = chars.join("");
  const out = [];
  inString = false;
  escaped = false;

  for (let i = 0; i < commentFree.length; i += 1) {
    const ch = commentFree[i];
    if (inString) {
      out.push(ch);
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      out.push(ch);
      continue;
    }

    if (ch === ",") {
      let j = i + 1;
      while (j < commentFree.length && /\s/.test(commentFree[j])) {
        j += 1;
      }
      if (commentFree[j] === "}" || commentFree[j] === "]") {
        continue;
      }
    }

    out.push(ch);
  }

  // Strip leading UTF-8 BOM if present
  const joined = out.join("");
  return joined.charCodeAt(0) === 0xfeff ? joined.slice(1) : joined;
}

export function parseJsonc(raw) {
  const text = String(raw || "");
  try {
    return JSON.parse(text);
  } catch {
    return JSON.parse(stripJsonCommentsAndTrailingCommas(text));
  }
}
