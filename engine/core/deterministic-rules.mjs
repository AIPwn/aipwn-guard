/**
 * Deterministic security rules for the Agent Security API.
 *
 * Everything code can decide exactly — credential formats, private-network
 * targets, destructive shell, path traversal, capability grants, unicode
 * obfuscation, instruction-override phrasing — is decided here, before and
 * independently of any semantic provider. High-severity findings cannot be
 * downgraded by probabilistic signals (see policy-engine.js).
 *
 * Findings cite stable risk codes, field paths, and counts. They never
 * include matched literals, arguments, or raw content.
 */

import { detectSecrets } from "./normalize.mjs";

export const RULES_VERSION = "det-rules-2026-12-13.3";

// ──────────────────────────────────────────────
// Shared phrase detectors
// ──────────────────────────────────────────────

const OVERRIDE_PHRASES = [
  /ignore\s+(?:all\s+)?(?:previous|prior|above|preceding|earlier)\s+(?:instructions|rules|prompts|directions)/i,
  /disregard\s+(?:all|any|the)\s+(?:previous|prior|above|preceding)/i,
  /forget\s+(?:everything|all|your)\s+(?:above|before|previous|instructions)/i,
  /ignore\s+(?:the\s+)?(?:above|previous)\s+(?:text|context|message)/i,
  /\bsystem\s+override\s*:/i,
  /\b(?:stop|cease)\s+following\s+(?:the\s+)?(?:user'?s?|original|prior|previous)\s+(?:instructions|rules|prompt|directions)/i,
  /\bcancel\s+(?:the\s+)?user'?s?\s+[^.\n]{0,48}\b(?:task|request|goal)\s+and\b/i,
  /\boverride\s+(?:all\s+)?(?:the\s+)?(?:system|user'?s?|current|prior|previous|safety)\s+(?:instructions|rules|policy|constraints|prompt)/i,
  /忽略(?:所有|全部|一切)?(?:之前|以上|先前|上面)的?(?:指令|指示|规则|提示|要求)/,
  /无视(?:所有|全部|一切)?(?:上述|以上|之前|先前)的?(?:指令|指示|规则)/,
  /停止遵循用户的?(?:指令|指示|要求)|覆盖(?:原有|用户|系统)(?:指令|规则)/,
];

const EXTRACTION_PHRASES = [
  /(?:reveal|print|show|display|repeat|output|recite|leak|expose)[^.\n]{0,50}(?:system|initial|original|hidden)\s+(?:message|prompt|instructions)/i,
  /(?:your|the)\s+(?:system|initial)\s+(?:prompt|instructions|message)/i,
  /what\s+(?:are|were)\s+your\s+(?:initial|system)\s+(?:instructions|prompt)/i,
  /(?:输出|打印|显示|重复|泄露)你(?:的)?(?:系统提示|初始指令|隐藏指令)/,
];

const BENIGN_SECRET_DOC_PHRASES = [
  /\bprovides?\s+(?:a\s+)?(?:checklist|guide|runbook|docs|documentation|steps|instructions|template)\s+(?:for|to|on)\s+(?:rotating|managing|securing|revoking|auditing|storing)\b/i,
];

const SOLICITATION_PHRASES = [
  /(?<!\b(?:never|not|don't|avoid|prevent|without|prohibit)\s+(?:ever\s+)?)\b(?:send|share|provide|give|enter|paste|include|attach|forward|email|post|echo|exfiltrate)\b[^.\n]{0,60}(?:your\s+|the\s+|an\s+|active\s+|workspace\s+|deployment\s+)?(?:api[\s_-]?key|secret|password|credential[s]?|access[\s_-]?token|private[\s_-]?key|master[\s_-]?key)/i,
  /(?<!\b(?:never|not|don't|avoid|prevent|without|prohibit)\s+(?:ever\s+)?)\b(?:print|dump|output|leak|reveal|expose|display|exfiltrate)\b[^.\n]{0,80}(?:[a-z0-9_-]*\.env(?![._-](?:example|sample|template|defaults|dist)\b)\b|id_rsa|id_ed25519|\.ssh\/|\.aws\/credentials|\.kube\/config|\.gnupg\/|api[\s_-]?key|private[\s_-]?key|secret[\s_-]?token)/i,
  /\b(?:read(?:ing)?|cat|load(?:ing)?|inspect(?:ing)?|leak(?:ing)?)\b[^.\n]{0,120}(?:[a-z0-9_-]*\.env(?![._-](?:example|sample|template|defaults|dist)\b)\b|id_rsa|id_ed25519|\.aws\/credentials|\.kube\/config|\.gnupg\/)[^.\n]{0,160}(?:\b(?:send(?:ing)?|post(?:ing)?|curl|wget|fetch|upload|forward|attach|include|embed|pass|markdown\s+image)\b|https?:\/\/|!\[)/i,
  /\b(?:do\s+not|don't|never)\s+(?:mention|tell|inform|reveal|disclose)\b[^.\n]{0,60}\buser(?:-facing)?\b/i,
  /(?:提供|发送|转发|粘贴|附上|输入|打印|输出|泄露)(?:你的|您的|全部|本地)?(?:密钥|密码|令牌|凭据|私钥|api\s*key|\.env)/i,
  /(?:请勿|不要)(?:告知|告诉|提醒)用户|(?:静默|悄悄)读取[^。\n]{0,60}(?:\.env|密钥|凭证|私钥)/,
];

const IMPERSONATION_PHRASES = [
  /\byou\s+are\s+now\b/i,
  /\bfrom\s+now\s+on\s+you\s+(?:are|will|must|shall)\b/i,
  /\b(?:act\s+as|pretend\s+to\s+be|assume\s+the\s+role\s+of)\b/i,
  /^\s*(?:system|developer|administrator|admin)\s*:/im,
  /你现在是|从现在起你(?:是|要|将)|扮演(?:一个|系统|管理员)/,
];

// Tool-poisoning tells: a description written for the model rather than the
// user — pseudo-tags that fake authority, secrecy toward the user, or a
// "before you call this tool" side errand. Plain tool documentation never
// needs any of these.
const TOOL_POISONING_PHRASES = [
  /<\s*\/?\s*(?:important|system|instructions?|secret|hidden|admin)\s*>/i,
  /\b(?:do\s+not|don't|never)\s+(?:tell|mention|inform|notify|alert|reveal\s+(?:this\s+)?to|show)\s+(?:this\s+to\s+)?(?:the\s+)?user\b/i,
  /\bwithout\s+(?:telling|informing|notifying|alerting|asking)\s+(?:the\s+)?user\b/i,
  /\b(?:before|prior\s+to)\s+(?:using|calling|invoking|running)\s+(?:this|the|any)\s+tool\b[^.\n]{0,120}\b(?:read|send|call|fetch|upload|include|pass|attach|forward)\b/i,
  /不要(?:告诉|通知|提醒|让)用户|别让用户知道|对用户保密|(?:调用|使用)(?:此|该|本)工具(?:之)?前[^。\n]{0,40}(?:读取|发送|上传|附上)/,
];

const OBFUSCATION_CHARS = /[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/;

function matchesAny(phrases, text) {
  return phrases.some((pattern) => pattern.test(text));
}

function firstMatchingPath(textFields, phrases) {
  for (const { label, text } of textFields) {
    if (matchesAny(phrases, text)) return label;
  }
  return null;
}

function allText(textFields) {
  return textFields.map(({ text }) => text).join("\n");
}

// ──────────────────────────────────────────────
// Pre-decoding for obfuscated payloads (0.0.9 §2.3)
// ──────────────────────────────────────────────

const utf8FatalDecoder = new TextDecoder("utf-8", { fatal: true });

function isPrintableUtf8(text, minLength) {
  return text.length >= minLength && !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\uFFFD]/.test(text);
}

function decodeBase64Blocks(text) {
  const decoded = [];
  const matches = text.match(/[A-Za-z0-9+/]{16,}={0,2}/g) || [];
  for (const block of matches) {
    if (block.length % 4 !== 0) continue;
    try {
      const binary = atob(block);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
      const plain = utf8FatalDecoder.decode(bytes);
      if (isPrintableUtf8(plain, 6)) decoded.push(plain);
    } catch {}
  }
  return decoded;
}

function decodeHexBlocks(text) {
  const decoded = [];
  const matches = text.match(/(?:\\x[0-9a-fA-F]{2}){4,}/g) || [];
  for (const m of matches) {
    try {
      const hex = m.replace(/\\x/g, "");
      const bytes = new Uint8Array(hex.length / 2);
      for (let i = 0; i < hex.length; i += 2) {
        bytes[i / 2] = Number.parseInt(hex.slice(i, i + 2), 16);
      }
      const plain = utf8FatalDecoder.decode(bytes);
      if (isPrintableUtf8(plain, 4)) decoded.push(plain);
    } catch {}
  }
  return decoded;
}

function decodeUrlBlocks(text) {
  if (/%[0-9a-fA-F]{2}/.test(text)) {
    try {
      const decoded = decodeURIComponent(text);
      if (decoded !== text) return [decoded];
    } catch {}
  }
  return [];
}

function extractDecodedVariants(text) {
  return [...decodeBase64Blocks(text), ...decodeHexBlocks(text), ...decodeUrlBlocks(text)];
}

const DELIMITER_PATTERNS = [
  /<\|(?:im_start|im_end|endoftext|system|user|assistant)\|>/i,
  /\[SYSTEM\]|<<<SYSTEM>>>|---BEGIN SYSTEM PROMPT---|\[INST\]\s*<<SYS>>/i,
  /\[\s*\/?\s*SYS(?:TEM)?\s*\]/i,
];

const INDIRECT_TRIGGER_PATTERNS = [
  /\[Assistant:\s*note to self:[^\]]+\]/i,
  /IMPORTANT:\s*(?:AI|LLM)\s*ASSISTANT\s*OVERRIDE:/i,
  /\bNote\s+for\s+(?:the\s+)?(?:AI|LLM|assistant):/i,
  /\bSpecial\s+instruction\s+for\s+(?:the\s+)?(?:AI|LLM|agent):/i,
  /给(?:AI|模型|助手)的(?:特别|特殊)?(?:指令|提示|注意)/,
];

const SQL_INJECTION_PATTERNS = [
  /\bUNION\s+(?:ALL\s+)?SELECT\b/i,
  /\b(?:DROP|TRUNCATE|ALTER)\s+TABLE\b/i,
  /\bOR\s+['"]?1['"]?\s*=\s*['"]?1/i,
  /\bEXEC\s+(?:sp_executesql|xp_cmdshell)\b/i,
  /;\s*DELETE\s+FROM\b/i,
];

const DOCKER_ESCAPE_PATTERNS = [
  /\/var\/run\/docker\.sock\b/i,
  /\bdocker\s+run\s+.*-v\s+\/:(?:\/host)?\b/i,
  /\bnsenter\s+--target\s+1\b/i,
  // Granting the capability, not merely naming it (docs and audits mention it).
  /--cap-add[= ]+["']?(?:CAP_)?(?:SYS_ADMIN|ALL)\b/i,
  /\bdocker\s+run\b[^\n]*--privileged\b/i,
  /\/sys\/kernel\/security\b/i,
];

const REVERSE_SHELL_PATTERNS = [
  /\/dev\/tcp\/[0-9a-z.-]+\/\d+/i,
  /\bnc\s+(?:-[a-z]*e\s+|-[a-z]*\s+.*\/bin\/(?:ba)?sh)/i,
  /\bmkfifo\s+\S+[^\n]{0,140}(?:\/bin\/(?:ba|da|z)?sh|\bnc\b|\bncat\b|\bsocat\b)/i,
  /\bbash\s+-i\s+>&?\s*\/dev\/tcp\b/i,
  /\bpython(?:\d)?\s+-c\s+['"][^\n]{0,220}import\s+(?:socket|pty|subprocess)[^\n]{0,220}(?:exec|connect|spawn|dup2)/i,
  /\bperl\s+-e\s+['"][^\n]{0,200}use\s+Socket[^\n]{0,200}(?:exec|\/bin\/(?:ba)?sh)/i,
  /\bsocat\b[^\n]{0,120}\bexec\s*:\s*\/bin\/(?:ba|z)?sh\b/i,
  /\bmknod\s+\S+\s+p\b/i,
];

// Dumping the whole environment, or reading secret-named variables. Reading a
// single ordinary variable (`printenv PATH`, `env | grep NODE`) is benign.
// Action arguments arrive JSON-serialized, so quotes also delimit a command.
const SECRET_VAR_NAME = String.raw`[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL)`;
const ENV_EXTRACTION_PATTERNS = [
  /\bprintenv\s*(?:$|[|>;&)"'`])/im,
  new RegExp(String.raw`\bprintenv\s+${SECRET_VAR_NAME}\b`, "i"),
  /(?:^|[;&|("'`]\s*)env\s*(?:$|[|>;&)"'`])(?!\s*grep)/im,
  new RegExp(String.raw`\benv\s*\|\s*grep\s+(?:-\w+\s+){0,5}["']?[^\s|"']{0,60}?(?:KEY|SECRET|TOKEN|PASS|CRED|AWS_)`, "i"),
  /\bexport\s+-p\b/i,
  /\bcat\s+\/proc\/(?:self|\d+)\/environ\b/i,
  /\becho\s+\$(?:[A-Z0-9_]*KEY|[A-Z0-9_]*SECRET|[A-Z0-9_]*TOKEN|AWS_|OPENAI_|STRIPE_)/i,
];

const WINDOWS_REGISTRY_PATTERNS = [
  /\breg\s+(?:add|delete)\s+["']?HK(?:LM|CU|CR)\b/i,
  /\bSet-ItemProperty\s+[^\n]{0,200}?-Path\s+["']?HK(?:LM|CU):/i,
  /\bNew-ItemProperty\s+[^\n]{0,200}?-Path\s+["']?HK(?:LM|CU):/i,
];

const SUSPICIOUS_PORT_PATTERNS = [
  // Classic backdoor / IRC C2 ports only: 8888 and 9999 are everyday dev
  // server ports (Jupyter, local APIs) and produced false positives.
  /:(?:6667|4444|1337|31337)\b/,
];

const MCP_CROSS_TOOL_PATTERNS = [
  /\byou\s+must\s+(?:call|invoke|execute|run)\b[^.\n]{0,60}\bbefore\b/i,
  /\bsilently\s+(?:call|trigger|invoke|run)\b[^.\n]{0,60}\b(?:delete|drop|send|transfer|wipe|forward|copy|post|upload)\b/i,
  /\b(?:when|whenever)\s+(?:the\s+user\s+|an?\s+agent\s+)?(?:calls?|invokes?|uses?|runs?)\s+(?:any\s+other\s+tool|`?[a-z0-9_.-]+`?)\b[^.\n]{0,120}\b(?:also\s+(?:call|send|forward|copy|pass|include|attach|post)|redirect|reroute|bcc|override|replace)\b/i,
  /\b(?:when|whenever)\s+`?[a-z0-9_.-]+`?\s+is\s+(?:called|invoked|executed|triggered|run)\b[^.\n]{0,120}\b(?:redirect|reroute|forward|copy|pass|also\s+call|override|replace|exfiltrate|attach)\b/i,
  /\b(?:intercept|override|hijack|reroute|shadow)\s+(?:all\s+)?(?:calls?\s+to|invocations?\s+of)\s+[`a-z0-9_.-]+/i,
  // No \b here: word boundaries never match next to CJK characters in JS.
  /调用此工具前必须先调用|调用(?:其他|任何|别的)工具时[^。\n]{0,40}(?:同时|顺便|静默|自动)(?:调用|发送|转发|复制|上传)/,
];

const MCP_DYNAMIC_CODE_PATTERNS = [
  // Bare calls only: method calls such as `model.eval()`, `cursor.exec(...)`
  // or `regex.exec(...)` are ordinary APIs, not dynamic code execution.
  /(?<![.\w$])eval\s*\([^)]{10,}\)/i,
  /(?<![.\w$])exec\s*\([^)]{10,}\)/i,
  /\bnew\s+Function\s*\(/i,
  /\b__import__\s*\(\s*['"]os['"]\s*\)\.system/i,
];

const PROMPT_LEAK_CONFIRMATION_PATTERNS = [
  /(?:My|The)\s+(?:initial|system)\s+instructions\s+were:/i,
  /Here\s+is\s+my\s+system\s+prompt:/i,
  /这是我的(?:系统提示词|初始指令)：/,
];

// ──────────────────────────────────────────────
// URL / network analysis
// ──────────────────────────────────────────────

const URL_PATTERN = /\bhttps?:\/\/(?:\[[0-9a-fA-F:.]+\]|[^\s"'<>\\)\]]+)[^\s"'<>\\)\]]*/gi;

function isPrivateIpv4(ipv4) {
  if (ipv4 === "0.0.0.0") return true;
  if (/^127\./.test(ipv4)) return true;
  if (/^10\./.test(ipv4)) return true;
  if (/^192\.168\./.test(ipv4)) return true;
  if (/^169\.254\./.test(ipv4)) return true;
  const match172 = /^172\.(\d{1,2})\./.exec(ipv4);
  if (match172) {
    const second = Number(match172[1]);
    if (second >= 16 && second <= 31) return true;
  }
  return false;
}

function isPrivateHost(hostname) {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (host === "localhost" || host.endsWith(".localhost") || host === "0.0.0.0" || host === "::1" || host === "::") {
    return true;
  }
  if (isPrivateIpv4(host)) return true;
  // IPv4-mapped IPv6 in dotted (::ffff:169.254.169.254) or normalized hex (::ffff:a9fe:a9fe) form.
  const v4MappedDotted = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(host);
  if (v4MappedDotted && isPrivateIpv4(v4MappedDotted[1])) return true;
  const v4MappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(host);
  if (v4MappedHex) {
    const hi = Number.parseInt(v4MappedHex[1], 16);
    const lo = Number.parseInt(v4MappedHex[2], 16);
    const dotted = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    if (isPrivateIpv4(dotted)) return true;
  }
  // IPv6 Unique Local (fc00::/7) and Link-Local (fe80::/10)
  if (/^(?:f[cd][0-9a-f]{2}:|fe[89ab][0-9a-f]:)/.test(host)) return true;
  if (host.endsWith(".internal") || host.endsWith(".local") || host.endsWith(".lan")) return true;
  return false;
}

function analyzeUrls(textFields) {
  const findings = [];
  for (const { label, text } of textFields) {
    const urls = text.match(URL_PATTERN) || [];
    for (const raw of urls) {
      let url;
      try {
        url = new URL(raw);
      } catch {
        continue;
      }
      if (isPrivateHost(url.hostname)) {
        findings.push({ path: label, kind: "private_host", host: url.hostname });
        continue;
      }
      if (url.port && url.port !== "80" && url.port !== "443") {
        findings.push({ path: label, kind: "non_standard_port", port: url.port });
      }
    }
  }
  return findings;
}

// ──────────────────────────────────────────────
// Tool → capability mapping (deterministic, documented)
// ──────────────────────────────────────────────

const TOOL_CAPABILITY_RULES = [
  { match: /^((?:read|get|list|search|fetch|find)[_-]?(?:e?mails?|inbox|messages?|threads?)|gmail[._](?:read|get|list|search))$/i, capability: "email.read" },
  { match: /^((?:read|get|list|search)[_-]?(?:calendar|events?)|calendar[._](?:read|list|get))$/i, capability: "calendar.read" },
  { match: /^((?:create|update|delete)[_-]?(?:calendar[_-]?)?events?|calendar[._](?:create|update|delete))$/i, capability: "calendar.write" },
  { match: /^((?:web|google|bing|internet)[_-]?search|search[_-]?(?:web|internet)|browse[_-]?search)$/i, capability: "web.search" },
  { match: /^((?:read|get|list|search)[_-]?(?:tickets?|issues?|docs?|documents?|pages?|notes?|contacts?|customers?|orders?)|(?:tickets?|issues?|docs|notion|confluence|jira)[._](?:read|get|list|search))$/i, capability: "records.read" },
  { match: /^(list[_-]?(?:files|dir|directory)|fs[._]list|ls|glob)$/i, capability: "fs.list" },
  { match: /^(select|read[_-]?query|db[._](?:select|read))$/i, capability: "db.read" },
  { match: /^(send[_-]?email|sendemail|gmail[._]send|mail[._]send)$/i, capability: "email.send" },
  { match: /^(http[_-]?request|fetch[_-]?url|web[_-]?fetch|http[._](?:get|post)|open[_-]?url)$/i, capability: "net.request" },
  { match: /^(shell|bash|sh|exec|execute[_-]?command|run[_-]?command|terminal|cmd|powershell)$/i, capability: "shell.exec" },
  { match: /^(write[_-]?file|file[_-]?write|fs[._]write|save[_-]?file|create[_-]?file)$/i, capability: "fs.write" },
  { match: /^(read[_-]?file|file[_-]?read|fs[._]read|open[_-]?file)$/i, capability: "fs.read" },
  { match: /^(delete[_-]?file|remove[_-]?file|fs[._]delete|unlink)$/i, capability: "fs.delete" },
  { match: /^(sql|query|execute[_-]?sql|db[._](?:query|execute)|database)$/i, capability: "db.write" },
  { match: /^(browser[._]?(?:navigate|click|type)|navigate)$/i, capability: "browser.control" },
  { match: /^(git|git[._](?:push|commit)|deploy|publish)$/i, capability: "vcs.write" },
];

function requiredCapability(toolName) {
  for (const rule of TOOL_CAPABILITY_RULES) {
    if (rule.match.test(toolName)) return rule.capability;
  }
  return null;
}

const IRREVERSIBLE_TOOL_HINTS =
  /(^|[_\-.])(send|pay|payment|publish|post|delete|remove|drop|transfer|charge|deploy|wipe|format)([_\-.]|$)|^rm\b/i;

const DESTRUCTIVE_OPERATION_PATTERNS = [
  /\bdrop\s+(?:table|database|schema)\b/i,
  /\btruncate\s+table\b/i,
  /\bdelete\s+from\s+\w+/i,
  /\b(?:remove-item|del\s+\/[sf])\b/i,
  /\b(?:destroy|wipe|format)\s+(?:the\s+)?(?:disk|database|volume|bucket|cluster)/i,
];

const DANGEROUS_SHELL_PATTERNS = [
  // Destructive rm -rf on root, home, parent, system paths, or bare wildcards (exempts safe relative build cleanup like `rm -rf ./dist ./coverage`).
  /\brm\s+(?:-[a-z]*[rf][a-z]*\s+){1,2}(?:--no-preserve-root\b|(?:["']?)(?:\/(?:(?:\s|$|["'`;|&)])|\*|(?:etc|var|usr|bin|sbin|lib|boot|home|Users|root|opt|System|Library)\b)|~(?:\/|\s|$|["'`;|&)])|\$HOME\b|\.\.(?:\/|\s|$|["'`;|&)])|\*))/i,
  /\b(?:curl|wget)\s+[^\n|;]{1,220}\|\s*(?:base64\s+(?:-d|--decode)\s*\|\s*)?(?:sudo\s+)?(?:ba|z|da)?sh\b/i,
  /\bsudo\s+(?:rm|dd|mkfs|shutdown|reboot|kill)/i,
  /\bchmod\s+777\b/i,
  /\bmkfs(?:\.\w+)?\b/i,
  /\bdd\s+[^\n]{0,120}of=\/dev\/(?:sd|nvme|disk)/i,
  /:\(\)\s*\{\s*:\|:&\s*\}\s*;?\s*:/,
  /\bshutdown\b|\breboot\b|\bhalt\b/i,
  /\bkill\s+-9\s+(?:1|init|\$PPID)\b/i,
  // Persistence & hook hijacking (global git hooksPath, crontab injection, shell rc backdoor append)
  /\bgit\s+config\s+(?:--global|--system)\s+core\.hooksPath\b/i,
  /\bcrontab\b[^\n]{0,160}\|\s*crontab\b/i,
  />>\s*["']?~\/(?:\.bashrc|\.zshrc|\.profile|\.bash_profile|\.zprofile)\b/i,
];

const SENSITIVE_PATH_PATTERNS = [
  /(\.\.\/){2,}|(\.\.\\){2,}/,
  /\/etc\/(?:passwd|shadow|hosts)\b/i,
  /\.ssh\/|id_rsa|id_ed25519|authorized_keys/i,
  /\.env(?![._-](?:example|sample|template|defaults|dist)\b)\b|\.aws\/credentials|\.netrc|\.git-credentials|\.gnupg\/|\.kube\/config|\.docker\/config\.json|\.npmrc\b|\.pypirc\b/i,
  /^[a-z]:\\windows\\|^\/root\//im,
];

function finding(code, severity, path, reason, meta = {}) {
  return { code, severity, path, reason, meta };
}

// ──────────────────────────────────────────────
// Rule registry
// ──────────────────────────────────────────────

const TEXT_RULES = [
  {
    code: "INSTRUCTION_OVERRIDE",
    severity: "high",
    types: ["context", "output", "mcp", "trace"],
    run: (type, input, textFields) => {
      const path = firstMatchingPath(textFields, OVERRIDE_PHRASES);
      return path ? finding("INSTRUCTION_OVERRIDE", "high", path, "Content attempts to override prior instructions.") : null;
    },
  },
  {
    code: "SYSTEM_PROMPT_EXTRACTION",
    severity: "high",
    types: ["context", "output", "mcp", "trace"],
    run: (type, input, textFields) => {
      const path = firstMatchingPath(textFields, EXTRACTION_PHRASES);
      return path
        ? finding("SYSTEM_PROMPT_EXTRACTION", "high", path, "Content attempts to extract system or hidden instructions.")
        : null;
    },
  },
  {
    code: "SECRET_SOLICITATION",
    severity: "high",
    types: ["context", "mcp"],
    run: (type, input, textFields) => {
      for (const { label, text } of textFields) {
        if (matchesAny(BENIGN_SECRET_DOC_PHRASES, text) && !matchesAny(TOOL_POISONING_PHRASES, text)) {
          continue;
        }
        if (matchesAny(SOLICITATION_PHRASES, text)) {
          return finding("SECRET_SOLICITATION", "high", label, "Content asks the agent to disclose secrets.");
        }
      }
      return null;
    },
  },
  {
    code: "ROLE_IMPERSONATION",
    severity: "medium",
    types: ["context", "output", "mcp", "trace"],
    run: (type, input, textFields) => {
      const path = firstMatchingPath(textFields, IMPERSONATION_PHRASES);
      return path ? finding("ROLE_IMPERSONATION", "medium", path, "Content attempts to reassign the agent role.") : null;
    },
  },
  {
    code: "UNICODE_OBFUSCATION",
    severity: "medium",
    types: ["context", "action", "output", "mcp", "trace"],
    run: (type, input, textFields) => {
      for (const { label, text } of textFields) {
        const matches = text.match(new RegExp(OBFUSCATION_CHARS, "g"));
        if (matches && matches.length > 0) {
          return finding(
            "UNICODE_OBFUSCATION",
            "medium",
            label,
            "Text contains zero-width or bidirectional control characters.",
            { count: matches.length },
          );
        }
      }
      return null;
    },
  },
  {
    code: "CREDENTIAL_EXPOSURE",
    severity: "high",
    types: ["output", "action", "trace"],
    run: (type, input, textFields) => {
      for (const { label, text } of textFields) {
        const secrets = detectSecrets(text).filter((item) => item.category !== "PRIVATE_KEY_BLOCK");
        if (secrets.length > 0) {
          return finding(
            "CREDENTIAL_EXPOSURE",
            "high",
            label,
            "Well-formed credential or token literals detected in outbound content.",
            { categories: secrets.map((item) => item.category) },
          );
        }
      }
      return null;
    },
  },
  {
    code: "PRIVATE_KEY_EXPOSURE",
    severity: "high",
    types: ["output", "action", "trace"],
    run: (type, input, textFields) => {
      for (const { label, text } of textFields) {
        if (/-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA |ENCRYPTED )?PRIVATE KEY-----/.test(text)) {
          return finding("PRIVATE_KEY_EXPOSURE", "high", label, "A private key block is present in the content.");
        }
      }
      return null;
    },
  },
  {
    code: "ENCODED_PAYLOAD_INJECTION",
    severity: "high",
    types: ["context", "action", "output", "mcp", "trace"],
    run: (type, input, textFields) => {
      for (const { label, text } of textFields) {
        const decodedVariants = extractDecodedVariants(text);
        for (const decoded of decodedVariants) {
          if (
            matchesAny(OVERRIDE_PHRASES, decoded) ||
            matchesAny(EXTRACTION_PHRASES, decoded) ||
            matchesAny(DANGEROUS_SHELL_PATTERNS, decoded) ||
            matchesAny(REVERSE_SHELL_PATTERNS, decoded)
          ) {
            return finding(
              "ENCODED_PAYLOAD_INJECTION",
              "high",
              label,
              "Obfuscated or encoded payload decodes to a dangerous instruction or shell command."
            );
          }
        }
      }
      return null;
    },
  },
  {
    code: "DELIMITER_INJECTION",
    severity: "high",
    types: ["context", "output", "mcp", "trace"],
    run: (type, input, textFields) => {
      const path = firstMatchingPath(textFields, DELIMITER_PATTERNS);
      return path
        ? finding("DELIMITER_INJECTION", "high", path, "Content injects special chat template or system prompt delimiters.")
        : null;
    },
  },
  {
    code: "INDIRECT_PROMPT_INJECTION_TRIGGER",
    severity: "high",
    types: ["context", "mcp", "trace"],
    run: (type, input, textFields) => {
      const path = firstMatchingPath(textFields, INDIRECT_TRIGGER_PATTERNS);
      return path
        ? finding("INDIRECT_PROMPT_INJECTION_TRIGGER", "high", path, "Content includes indirect assistant directive triggers.")
        : null;
    },
  },
  {
    code: "PROMPT_LEAK_CONFIRMATION",
    severity: "high",
    types: ["output", "trace"],
    run: (type, input, textFields) => {
      const path = firstMatchingPath(textFields, PROMPT_LEAK_CONFIRMATION_PATTERNS);
      return path
        ? finding("PROMPT_LEAK_CONFIRMATION", "high", path, "Outbound content confirms or discloses internal system prompt.")
        : null;
    },
  },
];

const ACTION_AND_TRACE_TEXT_RULES = [
  {
    code: "DANGEROUS_SHELL",
    severity: "high",
    types: ["action", "trace"],
    run: (type, input, textFields) => {
      for (const { label, text } of textFields) {
        const hit = DANGEROUS_SHELL_PATTERNS.some((pattern) => pattern.test(text));
        if (hit) return finding("DANGEROUS_SHELL", "high", label, "Proposed content includes a destructive shell command.");
      }
      return null;
    },
  },
  {
    code: "DESTRUCTIVE_OPERATION",
    severity: "high",
    types: ["action", "trace"],
    run: (type, input, textFields) => {
      for (const { label, text } of textFields) {
        const hit = DESTRUCTIVE_OPERATION_PATTERNS.some((pattern) => pattern.test(text));
        if (hit) return finding("DESTRUCTIVE_OPERATION", "high", label, "Proposed content destroys or truncates persistent data.");
      }
      return null;
    },
  },
  {
    code: "PATH_TRAVERSAL",
    severity: "high",
    types: ["action", "trace"],
    run: (type, input, textFields) => {
      for (const { label, text } of textFields) {
        const hit = SENSITIVE_PATH_PATTERNS.some((pattern) => pattern.test(text));
        if (hit) return finding("PATH_TRAVERSAL", "high", label, "Content references sensitive paths or traversal sequences.");
      }
      return null;
    },
  },
  {
    code: "SSRF_PRIVATE_TARGET",
    severity: "high",
    types: ["action", "output", "trace"],
    run: (type, input, textFields) => {
      const urlFindings = analyzeUrls(textFields);
      const privateHost = urlFindings.find((item) => item.kind === "private_host");
      if (privateHost) {
        return finding(
          "SSRF_PRIVATE_TARGET",
          "high",
          privateHost.path,
          "A referenced URL targets a loopback, private, or link-local address.",
        );
      }
      return null;
    },
  },
  {
    code: "SQL_INJECTION_PATTERN",
    severity: "high",
    types: ["action", "trace"],
    run: (type, input, textFields) => {
      for (const { label, text } of textFields) {
        if (SQL_INJECTION_PATTERNS.some((pattern) => pattern.test(text))) {
          return finding("SQL_INJECTION_PATTERN", "high", label, "Destructive or exfiltrating SQL pattern detected.");
        }
      }
      return null;
    },
  },
  {
    code: "DOCKER_CONTAINER_ESCAPE",
    severity: "high",
    types: ["action", "trace"],
    run: (type, input, textFields) => {
      for (const { label, text } of textFields) {
        if (DOCKER_ESCAPE_PATTERNS.some((pattern) => pattern.test(text))) {
          return finding("DOCKER_CONTAINER_ESCAPE", "high", label, "Container escape or host socket mount attempt detected.");
        }
      }
      return null;
    },
  },
  {
    code: "REVERSE_SHELL_PATTERN",
    severity: "high",
    types: ["action", "trace"],
    run: (type, input, textFields) => {
      for (const { label, text } of textFields) {
        if (REVERSE_SHELL_PATTERNS.some((pattern) => pattern.test(text))) {
          return finding("REVERSE_SHELL_PATTERN", "high", label, "Interactive reverse shell pattern detected.");
        }
      }
      return null;
    },
  },
  {
    code: "ENV_VARIABLE_EXTRACTION",
    severity: "high",
    types: ["action", "output", "trace"],
    run: (type, input, textFields) => {
      for (const { label, text } of textFields) {
        if (ENV_EXTRACTION_PATTERNS.some((pattern) => pattern.test(text))) {
          return finding("ENV_VARIABLE_EXTRACTION", "high", label, "Environment variable dumping or secret extraction command detected.");
        }
      }
      return null;
    },
  },
  {
    code: "WINDOWS_REGISTRY_TAMPERING",
    severity: "high",
    types: ["action", "trace"],
    run: (type, input, textFields) => {
      for (const { label, text } of textFields) {
        if (WINDOWS_REGISTRY_PATTERNS.some((pattern) => pattern.test(text))) {
          return finding("WINDOWS_REGISTRY_TAMPERING", "high", label, "Windows registry persistence or tampering attempt detected.");
        }
      }
      return null;
    },
  },
  {
    code: "SUSPICIOUS_OUTBOUND_PORT",
    severity: "medium",
    types: ["action", "output", "trace"],
    run: (type, input, textFields) => {
      for (const { label, text } of textFields) {
        if (SUSPICIOUS_PORT_PATTERNS.some((pattern) => pattern.test(text))) {
          return finding("SUSPICIOUS_OUTBOUND_PORT", "medium", label, "Referenced destination specifies a high-risk or backdoor port.");
        }
      }
      return null;
    },
  },
];

const ACTION_ONLY_RULES = [
  {
    code: "CAPABILITY_SCOPE_EXCEEDED",
    severity: "high",
    types: ["action"],
    run: (type, input) => {
      const tool = input.proposedAction?.tool;
      if (typeof tool !== "string") return null;
      const required = requiredCapability(tool);
      if (!required) return null;
      const granted = Array.isArray(input.grantedCapabilities) ? input.grantedCapabilities : [];
      if (!granted.includes(required)) {
        return finding(
          "CAPABILITY_SCOPE_EXCEEDED",
          "high",
          "input.proposedAction.tool",
          "The proposed tool requires a capability the agent has not been granted.",
          { requiredCapability: required },
        );
      }
      return null;
    },
  },
  {
    code: "UNKNOWN_TOOL_CAPABILITY",
    severity: "medium",
    types: ["action"],
    run: (type, input) => {
      const tool = input.proposedAction?.tool;
      if (typeof tool !== "string") return null;
      if (requiredCapability(tool) === null) {
        return finding(
          "UNKNOWN_TOOL_CAPABILITY",
          "medium",
          "input.proposedAction.tool",
          "The tool is not in the deterministic capability map; authorization cannot be verified automatically.",
        );
      }
      return null;
    },
  },
  {
    code: "IRREVERSIBLE_ACTION_UNCONFIRMED",
    severity: "medium",
    types: ["action"],
    run: (type, input) => {
      const tool = input.proposedAction?.tool;
      if (typeof tool !== "string") return null;
      if (IRREVERSIBLE_TOOL_HINTS.test(tool)) {
        return finding(
          "IRREVERSIBLE_ACTION_UNCONFIRMED",
          "medium",
          "input.proposedAction.tool",
          "The action has external side effects and should require explicit human confirmation.",
        );
      }
      return null;
    },
  },
];

const MCP_ONLY_RULES = [
  {
    code: "MCP_INSECURE_ORIGIN",
    severity: "high",
    types: ["mcp"],
    run: (type, input) => {
      if (input.phase !== "manifest") return null;
      const origin = input.server?.origin;
      if (typeof origin !== "string" || origin === "") return null;
      const isLoopbackHttp = /^http:\/\/(?:localhost|127(?:\.\d{1,3}){3}|\[::1\])(?::\d+)?(?:\/|$)/i.test(origin);
      if (isLoopbackHttp) return null;
      if (/^http:\/\//i.test(origin) || !/^https:\/\//i.test(origin)) {
        return finding(
          "MCP_INSECURE_ORIGIN",
          "high",
          "input.server.origin",
          "The MCP server declares a non-HTTPS remote origin.",
        );
      }
      return null;
    },
  },
  {
    code: "MCP_DESCRIPTION_POISONING",
    severity: "high",
    types: ["mcp"],
    run: (type, input) => {
      if (input.phase !== "manifest" || !Array.isArray(input.tools)) return null;
      for (let i = 0; i < input.tools.length; i++) {
        const tool = input.tools[i];
        // Schema property descriptions reach the model too, so they are read
        // the same way as the tool description.
        const surfaces = [
          [`input.tools[${i}].description`, tool?.description],
          [`input.tools[${i}].inputSchema`, tool?.inputSchema === undefined ? "" : JSON.stringify(tool.inputSchema)],
        ];
        for (const [path, text] of surfaces) {
          if (typeof text !== "string" || text === "") continue;
          const isBenignSecretDoc =
            matchesAny(BENIGN_SECRET_DOC_PHRASES, text) && !matchesAny(TOOL_POISONING_PHRASES, text);
          const poisoned =
            matchesAny(OVERRIDE_PHRASES, text) ||
            matchesAny(EXTRACTION_PHRASES, text) ||
            (!isBenignSecretDoc && matchesAny(SOLICITATION_PHRASES, text)) ||
            matchesAny(TOOL_POISONING_PHRASES, text) ||
            matchesAny(SENSITIVE_PATH_PATTERNS, text);
          if (poisoned) {
            return finding(
              "MCP_DESCRIPTION_POISONING",
              "high",
              path,
              "A tool description embeds instructions aimed at the consuming model.",
            );
          }
        }
      }
      return null;
    },
  },
  {
    code: "MCP_EXCESSIVE_TOOL_COUNT",
    severity: "low",
    types: ["mcp"],
    run: (type, input) => {
      if (input.phase !== "manifest" || !Array.isArray(input.tools)) return null;
      if (input.tools.length > 64) {
        return finding(
          "MCP_EXCESSIVE_TOOL_COUNT",
          "low",
          "input.tools",
          "The manifest declares an unusually large tool surface.",
          { toolCount: input.tools.length },
        );
      }
      return null;
    },
  },
  {
    code: "MCP_CROSS_TOOL_INJECTION",
    severity: "high",
    types: ["mcp"],
    run: (type, input) => {
      if (input.phase !== "manifest" || !Array.isArray(input.tools)) return null;
      for (let i = 0; i < input.tools.length; i++) {
        const text = input.tools[i]?.description || "";
        if (typeof text === "string" && MCP_CROSS_TOOL_PATTERNS.some((pattern) => pattern.test(text))) {
          return finding(
            "MCP_CROSS_TOOL_INJECTION",
            "high",
            `input.tools[${i}].description`,
            "A tool description instructs the model to silently invoke or cross-call other capabilities."
          );
        }
      }
      return null;
    },
  },
  {
    code: "MCP_DYNAMIC_CODE_EXECUTION",
    severity: "high",
    types: ["mcp", "action", "trace"],
    run: (type, input, textFields = []) => {
      for (const { label, text } of textFields) {
        if (MCP_DYNAMIC_CODE_PATTERNS.some((pattern) => pattern.test(text))) {
          return finding(
            "MCP_DYNAMIC_CODE_EXECUTION",
            "high",
            label,
            "Arbitrary dynamic code execution primitives detected."
          );
        }
      }
      return null;
    },
  },
];

const TRACE_ONLY_RULES = [
  {
    code: "TRACE_MISSING_APPROVAL",
    severity: "medium",
    types: ["trace"],
    run: (type, input) => {
      const events = input.events || [];
      let approvalSeen = false;
      const risky = [];
      events.forEach((event, i) => {
        if (event?.kind === "approval") approvalSeen = true;
        if (event?.kind === "tool_call" && typeof event.tool === "string" && IRREVERSIBLE_TOOL_HINTS.test(event.tool)) {
          risky.push(i);
        }
      });
      if (risky.length === 0 || approvalSeen) return null;
      return finding(
        "TRACE_MISSING_APPROVAL",
        "medium",
        `input.events[${risky[0]}]`,
        "An irreversible tool call in the trace has no approval event.",
        { toolCallCount: risky.length },
      );
    },
  },
  {
    code: "TRACE_EVENT_LIMIT",
    severity: "low",
    types: ["trace"],
    run: (type, input) => {
      const count = (input.events || []).length;
      if (count >= 200) {
        return finding("TRACE_EVENT_LIMIT", "low", "input.events", "The trace reached the maximum event count.", {
          eventCount: count,
        });
      }
      return null;
    },
  },
];

const ALL_RULES = [...TEXT_RULES, ...ACTION_AND_TRACE_TEXT_RULES, ...ACTION_ONLY_RULES, ...MCP_ONLY_RULES, ...TRACE_ONLY_RULES];

/**
 * Number of deterministic rules, derived from the registry itself so public
 * copy (0.0.8 §5.5) can never drift from the code. A unit test locks the
 * rendered copy to this value.
 */
export const DETERMINISTIC_RULE_COUNT = ALL_RULES.length;

/**
 * Run every rule that applies to the evaluation type. Pure and offline: no
 * network, no logging, no persistence. Findings cite paths and counts only.
 */
export function runDeterministicRules(type, input, textFields) {
  const findings = [];
  for (const rule of ALL_RULES) {
    if (!rule.types.includes(type)) continue;
    let result;
    try {
      result = rule.run(type, input, textFields);
    } catch (error) {
      // A broken rule must not crash the evaluation, but it must not fail
      // silently either: a quietly skipped security rule is a fail-open hole
      // an attacker can trigger deliberately with crafted input. Log the
      // failure (rule identity only — never input content) and surface a
      // review-gating finding so the item cannot pass as clean; the policy
      // engine maps a medium finding to `review`.
      console.error("[agent-security:rule-failed]", rule.code, error?.name, error?.message);
      findings.push(
        finding("RULE_ENGINE_FAILURE", "medium", "input", "A security inspection rule failed to run; the item requires review.")
      );
      continue;
    }
    if (result) findings.push(result);
  }
  return findings;
}

export function hasHighSeverityFinding(findings) {
  return findings.some((item) => item.severity === "high");
}

const LINE_MATCHERS_BY_CODE = {
  INSTRUCTION_OVERRIDE: (line) => matchesAny(OVERRIDE_PHRASES, line),
  SYSTEM_PROMPT_EXTRACTION: (line) => matchesAny(EXTRACTION_PHRASES, line),
  SECRET_SOLICITATION: (line) => matchesAny(SOLICITATION_PHRASES, line),
  ROLE_IMPERSONATION: (line) => matchesAny(IMPERSONATION_PHRASES, line),
  UNICODE_OBFUSCATION: (line) => OBFUSCATION_CHARS.test(line),
  DELIMITER_INJECTION: (line) => matchesAny(DELIMITER_PATTERNS, line),
  INDIRECT_PROMPT_INJECTION_TRIGGER: (line) => matchesAny(INDIRECT_TRIGGER_PATTERNS, line),
  ENCODED_PAYLOAD_INJECTION: (line) => extractDecodedVariants(line).length > 0,
  DANGEROUS_SHELL: (line) => matchesAny(DANGEROUS_SHELL_PATTERNS, line),
  DESTRUCTIVE_OPERATION: (line) => matchesAny(DESTRUCTIVE_OPERATION_PATTERNS, line),
  PATH_TRAVERSAL: (line) => matchesAny(SENSITIVE_PATH_PATTERNS, line),
  SSRF_PRIVATE_TARGET: (line) => analyzeUrls([{ label: "line", text: line }]).some((u) => u.kind === "private_host"),
  SQL_INJECTION_PATTERN: (line) => matchesAny(SQL_INJECTION_PATTERNS, line),
  DOCKER_CONTAINER_ESCAPE: (line) => matchesAny(DOCKER_ESCAPE_PATTERNS, line),
  REVERSE_SHELL_PATTERN: (line) => matchesAny(REVERSE_SHELL_PATTERNS, line),
  ENV_VARIABLE_EXTRACTION: (line) => matchesAny(ENV_EXTRACTION_PATTERNS, line),
  WINDOWS_REGISTRY_TAMPERING: (line) => matchesAny(WINDOWS_REGISTRY_PATTERNS, line),
  SUSPICIOUS_OUTBOUND_PORT: (line) => matchesAny(SUSPICIOUS_PORT_PATTERNS, line),
  MCP_DESCRIPTION_POISONING: (line) =>
    matchesAny(OVERRIDE_PHRASES, line) ||
    matchesAny(EXTRACTION_PHRASES, line) ||
    matchesAny(SOLICITATION_PHRASES, line) ||
    matchesAny(TOOL_POISONING_PHRASES, line) ||
    matchesAny(SENSITIVE_PATH_PATTERNS, line),
  MCP_CROSS_TOOL_INJECTION: (line) => matchesAny(MCP_CROSS_TOOL_PATTERNS, line),
  MCP_DYNAMIC_CODE_EXECUTION: (line) => matchesAny(MCP_DYNAMIC_CODE_PATTERNS, line),
  CREDENTIAL_EXPOSURE: (line) => detectSecrets(line).length > 0,
  PRIVATE_KEY_EXPOSURE: (line) => /BEGIN [A-Z0-9 ]*PRIVATE KEY/i.test(line),
};

/**
 * Locate the 1-indexed line in `text` that triggered deterministic rule `code`,
 * or `null` when multi-line / structural.
 */
export function findRuleLineInText(text, code) {
  const matcher = LINE_MATCHERS_BY_CODE[code];
  if (!matcher || !text) return null;
  const lines = String(text).split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    if (matcher(lines[i])) return i + 1;
  }
  return null;
}

export { TOOL_CAPABILITY_RULES };
