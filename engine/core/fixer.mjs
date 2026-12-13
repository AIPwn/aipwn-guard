/**
 * Deterministic, zero-semantic-guess remediation engine (`aipwn-guard fix` and
 * `inspect-unicode.mjs --strip`).
 *
 * Strictly limited to 100% safe, reversible structural cleanups:
 *   1. Stripping invisible zero-width and bidirectional override Unicode characters
 *      (`U+061C`, `U+200B`–`U+200F`, `U+202A`–`U+202E`, `U+2060`, `U+2066`–`U+2069`, `U+FEFF`).
 *   2. Replacing hardcoded credential literals in MCP `env` / `environment` / `headers`
 *      JSON blocks with `${ENV_VAR}` placeholders (never echoing raw secret values).
 *
 * Pure browser-safe ESM (zero `node:*` imports).
 */

import { detectSecrets } from "./normalize.mjs";
import { parseJsonc } from "./parsers/jsonc.mjs";

const INVISIBLE_CODEPOINTS = {
  0x061c: "ALM",
  0x200b: "ZWSP",
  0x200c: "ZWNJ",
  0x200d: "ZWJ",
  0x200e: "LRM",
  0x200f: "RLM",
  0x202a: "LRE",
  0x202b: "RLE",
  0x202c: "PDF",
  0x202d: "LRO",
  0x202e: "RLO",
  0x2060: "WJ",
  0x2066: "LRI",
  0x2067: "RLI",
  0x2068: "FSI",
  0x2069: "PDI",
  0xfeff: "BOM"
};

const ENV_PLACEHOLDER_ONLY = /^\$\{?[A-Za-z0-9_.-]+\}?$/;

export function stripHiddenUnicode(rawText) {
  const src = String(rawText || "");
  const out = [];
  const codes = new Set();
  let removedCount = 0;

  for (const ch of src) {
    const cp = ch.codePointAt(0);
    if (INVISIBLE_CODEPOINTS[cp]) {
      removedCount += 1;
      codes.add(`U+${cp.toString(16).toUpperCase().padStart(4, "0")} ${INVISIBLE_CODEPOINTS[cp]}`);
    } else {
      out.push(ch);
    }
  }

  return {
    changed: removedCount > 0,
    removedCount,
    codesRemoved: [...codes],
    fixedContent: removedCount > 0 ? out.join("") : src
  };
}

function toSafeEnvName(rawKey, serverName = "") {
  const cleaned = String(rawKey || "")
    .replace(/[^A-Za-z0-9_]/g, "_")
    .replace(/^_+|_+$/g, "")
    .toUpperCase();
  if (cleaned && cleaned !== "AUTHORIZATION") return cleaned;
  const prefix = String(serverName || "MCP")
    .replace(/[^A-Za-z0-9_]/g, "_")
    .replace(/^_+|_+$/g, "")
    .toUpperCase();
  return `${prefix || "MCP"}_AUTH_TOKEN`;
}

function collectJsonServerMaps(config) {
  const maps = [];
  for (const key of ["mcpServers", "servers", "context_servers", "mcp"]) {
    if (config?.[key] && typeof config[key] === "object" && !Array.isArray(config[key])) {
      maps.push({ prefix: key, servers: config[key] });
    }
  }
  if (config?.projects && typeof config.projects === "object" && !Array.isArray(config.projects)) {
    for (const [proj, projCfg] of Object.entries(config.projects)) {
      if (projCfg?.mcpServers && typeof projCfg.mcpServers === "object" && !Array.isArray(projCfg.mcpServers)) {
        maps.push({ prefix: `projects["${proj}"].mcpServers`, servers: projCfg.mcpServers });
      }
    }
  }
  return maps;
}

export function scrubJsonConfigSecrets(rawText) {
  const text = String(rawText || "");
  let parsed;
  try {
    parsed = parseJsonc(text);
  } catch {
    return { changed: false, replacements: [], fixedContent: text };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { changed: false, replacements: [], fixedContent: text };
  }

  let updatedText = text;
  const replacements = [];

  for (const { prefix, servers } of collectJsonServerMaps(parsed)) {
    for (const [serverName, serverCfg] of Object.entries(servers)) {
      if (!serverCfg || typeof serverCfg !== "object") continue;

      for (const envField of ["env", "environment"]) {
        const envObj = serverCfg[envField];
        if (!envObj || typeof envObj !== "object" || Array.isArray(envObj)) continue;
        for (const [envKey, envVal] of Object.entries(envObj)) {
          if (typeof envVal !== "string" || !envVal.trim()) continue;
          if (ENV_PLACEHOLDER_ONLY.test(envVal.trim())) continue;
          if (detectSecrets(`${envKey}=${envVal}`).length === 0) continue;

          const placeholder = `\${${toSafeEnvName(envKey, serverName)}}`;
          const rawLiteralJson = JSON.stringify(envVal);
          const nextLiteralJson = JSON.stringify(placeholder);
          if (updatedText.includes(rawLiteralJson)) {
            updatedText = updatedText.replaceAll(rawLiteralJson, nextLiteralJson);
            replacements.push({
              path: `${prefix}.${serverName}.${envField}.${envKey}`,
              placeholder
            });
          }
        }
      }

      if (serverCfg.headers && typeof serverCfg.headers === "object" && !Array.isArray(serverCfg.headers)) {
        for (const [headerKey, headerVal] of Object.entries(serverCfg.headers)) {
          if (typeof headerVal !== "string" || !headerVal.trim()) continue;
          const authPrefixMatch = headerVal.trim().match(/^(Bearer|Basic|Token)\s+(.+)$/i);
          const bareToken = authPrefixMatch ? authPrefixMatch[2].trim() : headerVal.trim();
          if (ENV_PLACEHOLDER_ONLY.test(headerVal.trim()) || ENV_PLACEHOLDER_ONLY.test(bareToken)) continue;
          if (detectSecrets(`${headerKey}: ${bareToken}`).length === 0) continue;

          const envName = toSafeEnvName(headerKey, serverName);
          const placeholder = authPrefixMatch ? `${authPrefixMatch[1]} \${${envName}}` : `\${${envName}}`;
          const rawLiteralJson = JSON.stringify(headerVal);
          const nextLiteralJson = JSON.stringify(placeholder);
          if (updatedText.includes(rawLiteralJson)) {
            updatedText = updatedText.replaceAll(rawLiteralJson, nextLiteralJson);
            replacements.push({
              path: `${prefix}.${serverName}.headers.${headerKey}`,
              placeholder
            });
          }
        }
      }
    }
  }

  return {
    changed: replacements.length > 0,
    replacements,
    fixedContent: updatedText
  };
}

export function fixFileContent(relPath, rawContent, { unicodeOnly = false } = {}) {
  const unicodeRes = stripHiddenUnicode(rawContent);
  let current = unicodeRes.fixedContent;
  let secretRes = { changed: false, replacements: [] };

  const lower = String(relPath || "").toLowerCase();
  if (!unicodeOnly && (lower.endsWith(".json") || lower.endsWith(".jsonc"))) {
    secretRes = scrubJsonConfigSecrets(current);
    current = secretRes.fixedContent;
  }

  return {
    path: relPath,
    changed: unicodeRes.changed || secretRes.changed,
    unicodeRemoved: unicodeRes.removedCount,
    unicodeCodes: unicodeRes.codesRemoved,
    secretReplacements: secretRes.replacements,
    fixedContent: current
  };
}
