/**
 * Zero-dependency, browser-safe auditor for GitHub Actions workflows
 * (`.github/workflows/*.yml`, `.yaml`), focusing on 2026 AI Agent CI/CD attack
 * vectors:
 *   1. `AIPWN-CI-001` (`GHA_PULL_REQUEST_TARGET_CHECKOUT`) — `pull_request_target`
 *      checking out untrusted PR head refs ("Pwn Request").
 *   2. `AIPWN-CI-002` (`GHA_UNTRUSTED_PROMPT_OR_SHELL_INJECTION`) — interpolating
 *      `${{ github.event.issue.body }}`, `comment.body`, `pull_request.body`,
 *      or `head_ref` directly into `run:` shell commands or AI Agent `prompt:` inputs.
 *   3. `AIPWN-CI-003` (`GHA_EXCESSIVE_AGENT_PERMISSIONS`) — `permissions: write-all`
 *      or autonomous AI coding agents granted `contents: write` on untrusted triggers.
 *
 * Also checks for invisible/bidi Unicode (`UNICODE_OBFUSCATION`) and hardcoded
 * credential literals (`CREDENTIAL_EXPOSURE`) without false-positiving on
 * `${{ secrets.* }}` references or standard CI workflows.
 */

import { detectSecrets } from "./normalize.mjs";

const UNTRUSTED_GHA_EXPR_RE =
  /\$\{\{\s*github\.(?:event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body)|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|commits\[[^\]]+\]\.message|head_commit\.message|pages\[[^\]]+\]\.page_name)|head_ref)\b[^}]*\}\}/i;

const PR_TARGET_HEAD_REF_RE =
  /\bref\s*:\s*["']?\$\{\{\s*github\.(?:event\.pull_request\.head\.(?:sha|ref)|head_ref)\s*\}\}["']?|\bref\s*:\s*["']?refs\/pull\/\$\{\{\s*github\.event\.(?:pull_request\.)?number\s*\}\}\/(?:head|merge)["']?/i;

const AI_AGENT_ACTION_OR_CLI_RE =
  /\b(?:anthropics\/claude-code(?:-base)?-action|openai\/codex-action|github\/gh-aw|cursor-(?:agent|cli)|claude\s+[^\n]*--dangerously-skip-permissions|codex\s+[^\n]*(?:--yolo|--dangerously-bypass-approvals-and-sandbox))\b/i;

const HIDDEN_UNICODE_RE = /[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/;

function stripInlineComment(line) {
  const trimmed = line.trim();
  if (trimmed.startsWith("#")) return "";
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && line[i - 1] !== "\\") inDouble = !inDouble;
    else if (ch === "#" && !inSingle && !inDouble && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i);
    }
  }
  return line;
}

function indentOf(line) {
  const m = line.match(/^(\s*)/);
  return m ? m[1].length : 0;
}

function detectTriggers(cleanLines) {
  const triggers = new Set();
  let inOnBlock = false;
  let onIndent = 0;

  for (const raw of cleanLines) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const indent = indentOf(raw);

    const inlineOn = trimmed.match(/^on\s*:\s*(.+)$/);
    if (inlineOn && indent === 0) {
      const rhs = inlineOn[1].trim();
      for (const name of ["pull_request_target", "issue_comment", "issues", "discussion", "discussion_comment", "pull_request", "workflow_run"]) {
        if (new RegExp(`\\b${name}\\b`).test(rhs)) triggers.add(name);
      }
      inOnBlock = false;
      continue;
    }

    if (/^on\s*:\s*$/.test(trimmed) && indent === 0) {
      inOnBlock = true;
      onIndent = indent;
      continue;
    }

    if (inOnBlock) {
      if (indent <= onIndent && /^[a-zA-Z0-9_-]+\s*:/.test(trimmed)) {
        inOnBlock = false;
        continue;
      }
      const keyMatch = trimmed.match(/^([a-zA-Z0-9_-]+)\s*:/);
      if (keyMatch && indent <= onIndent + 4) {
        triggers.add(keyMatch[1]);
      }
    }
  }

  return triggers;
}

export function auditCiWorkflowYaml(rawContent, filePath = ".github/workflows/workflow.yml") {
  const text = String(rawContent || "");
  const rawLines = text.split(/\r?\n/);
  const cleanLines = rawLines.map((l) => stripInlineComment(l));
  const findings = [];
  const seen = new Set();

  const add = (item) => {
    const key = `${item.code}::${item.path}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push(item);
  };

  const triggers = detectTriggers(cleanLines);
  const hasPrTarget = triggers.has("pull_request_target");
  const hasUntrustedExternalTrigger =
    hasPrTarget ||
    triggers.has("issue_comment") ||
    triggers.has("issues") ||
    triggers.has("discussion") ||
    triggers.has("discussion_comment");

  // 1. AIPWN-CI-001: pull_request_target + untrusted PR head checkout
  if (hasPrTarget) {
    let sawCheckoutRecently = false;
    for (let i = 0; i < cleanLines.length; i += 1) {
      const line = cleanLines[i];
      if (/uses\s*:\s*actions\/checkout@/i.test(line)) {
        sawCheckoutRecently = true;
      } else if (/^\s*-\s+(?:name|uses|run)\s*:/i.test(line)) {
        sawCheckoutRecently = /uses\s*:\s*actions\/checkout@/i.test(line);
      }
      if (sawCheckoutRecently && PR_TARGET_HEAD_REF_RE.test(line)) {
        add({
          code: "GHA_PULL_REQUEST_TARGET_CHECKOUT",
          severity: "critical",
          path: `jobs.checkout.ref`,
          _line: i + 1,
          reason:
            "Workflow triggered by pull_request_target checks out untrusted PR head code with base-repo write permissions and secrets."
        });
      }
    }
  }

  // 2. AIPWN-CI-002: Untrusted GitHub event fields interpolated directly into `run:` or AI Agent `prompt:` blocks
  let activeSink = null; // { kind: "run" | "prompt", baseIndent: number }
  for (let i = 0; i < cleanLines.length; i += 1) {
    const line = cleanLines[i];
    const trimmed = line.trim();
    if (!trimmed) continue;
    const indent = indentOf(line);

    if (activeSink && indent <= activeSink.baseIndent) {
      activeSink = null;
    }

    const sinkMatch = trimmed.match(/^(?:-\s+)?(run|prompt|direct_prompt|custom_instructions|system_prompt)\s*:\s*(.*)$/i);
    if (sinkMatch) {
      const sinkKey = sinkMatch[1].toLowerCase();
      const rhs = sinkMatch[2].trim();
      const kind = sinkKey === "run" ? "run" : "prompt";

      if (UNTRUSTED_GHA_EXPR_RE.test(rhs)) {
        add({
          code: "GHA_UNTRUSTED_PROMPT_OR_SHELL_INJECTION",
          severity: "critical",
          path: `steps.${sinkKey}:line:${i + 1}`,
          _line: i + 1,
          reason:
            kind === "run"
              ? "Untrusted GitHub event text is interpolated directly into a shell `run:` command (pass via `env:` instead)."
              : "Untrusted GitHub issue/PR/comment text is interpolated directly into an AI agent prompt parameter."
        });
      }

      if (rhs === "" || /^[|>][-+]?$/.test(rhs)) {
        activeSink = { kind, sinkKey, baseIndent: indent };
      } else {
        activeSink = null;
      }
      continue;
    }

    if (activeSink && UNTRUSTED_GHA_EXPR_RE.test(trimmed)) {
      add({
        code: "GHA_UNTRUSTED_PROMPT_OR_SHELL_INJECTION",
        severity: "critical",
        path: `steps.${activeSink.sinkKey}:line:${i + 1}`,
        _line: i + 1,
        reason:
          activeSink.kind === "run"
            ? "Untrusted GitHub event text is interpolated directly inside a multi-line shell `run:` script (pass via `env:` instead)."
            : "Untrusted GitHub issue/PR/comment text is interpolated directly inside an AI agent prompt block."
      });
    }
  }

  // 3. AIPWN-CI-003: Excessive workflow/agent permissions (`permissions: write-all` or write-capable agent on external triggers)
  let writeAllLine = 0;
  let contentsWriteLine = 0;
  let agentStepLine = 0;

  for (let i = 0; i < cleanLines.length; i += 1) {
    const trimmed = cleanLines[i].trim();
    if (!trimmed) continue;
    if (/^permissions\s*:\s*write-all\b/i.test(trimmed) && !writeAllLine) {
      writeAllLine = i + 1;
    }
    if (/^contents\s*:\s*write\b/i.test(trimmed) && !contentsWriteLine) {
      contentsWriteLine = i + 1;
    }
    if (AI_AGENT_ACTION_OR_CLI_RE.test(trimmed) && !agentStepLine) {
      agentStepLine = i + 1;
    }
  }

  if (writeAllLine > 0) {
    add({
      code: "GHA_EXCESSIVE_AGENT_PERMISSIONS",
      severity: "high",
      path: "permissions",
      _line: writeAllLine,
      reason: "Workflow grants global `permissions: write-all` instead of least-privilege token scopes."
    });
  } else if (agentStepLine > 0 && contentsWriteLine > 0 && hasUntrustedExternalTrigger) {
    add({
      code: "GHA_EXCESSIVE_AGENT_PERMISSIONS",
      severity: "high",
      path: "permissions.contents",
      _line: contentsWriteLine,
      reason:
        "Autonomous AI coding agent runs with `contents: write` on untrusted external issue/PR triggers."
    });
  }

  // 4. Hidden invisible/bidi Unicode & hardcoded secret literals (excluding ${{ secrets.* }})
  for (let i = 0; i < rawLines.length; i += 1) {
    if (HIDDEN_UNICODE_RE.test(rawLines[i])) {
      add({
        code: "UNICODE_OBFUSCATION",
        severity: "medium",
        path: `workflow.unicode`,
        _line: i + 1,
        reason: "Invisible zero-width or bidirectional Unicode character detected inside CI workflow."
      });
      break;
    }
  }

  const scrubbedForSecrets = cleanLines
    .map((l) => l.replace(/\$\{\{[^}]*\}\}/g, "GHA_EXPR"))
    .join("\n");
  const secrets = detectSecrets(scrubbedForSecrets);
  if (secrets.length > 0) {
    add({
      code: "CREDENTIAL_EXPOSURE",
      severity: "high",
      path: "workflow.secrets",
      reason: `Hardcoded credential literal (${[...new Set(secrets.map((s) => s.category || s.kind))].join(", ")}) in CI workflow; use GitHub Actions secrets instead.`
    });
  }

  return { filePath, findings };
}
