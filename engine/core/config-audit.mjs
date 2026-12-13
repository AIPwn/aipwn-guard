/**
 * Unified, zero-dependency, browser- & Node-safe security auditor for coding
 * agent configs (.mcp.json, .claude.json, .vscode/mcp.json, .claude/settings.json,
 * .vscode/tasks.json), rule files (CLAUDE.md, .cursorrules, AGENTS.md), and
 * shell commands.
 *
 * Shared by the web portal (/, /agent-security) and the standalone offline CLI
 * (tools/agent-guard). Never echoes secret literals.
 */

import { collectTextFields, detectSecrets } from "./normalize.mjs";
import { runDeterministicRules } from "./deterministic-rules.mjs";
import { decide } from "./policy-engine.mjs";
import { parseJsonc } from "./parsers/jsonc.mjs";
import { auditCiWorkflowYaml } from "./ci-workflow-audit.mjs";

const ENV_PLACEHOLDER_ONLY = /^\$\{?[A-Za-z0-9_.-]+\}?$/;
const BROAD_ALLOW_PERMISSION = /^(?:bash(?:\(\*\)|\s*\(\s*\*\s*\))?|shell(?:\(\*\))?|\*|edit\(\*\)|write\(\*\))$/i;
const DANGEROUS_AGENT_FLAGS = /(?:--dangerously-skip-permissions|--yolo\b|--allow-all\b|--no-sandbox\b)/i;

const INVISIBLE_NAMES = {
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

export const REMEDIATION_GUIDE = {
  CREDENTIAL_EXPOSURE: {
    en: "Remove the hardcoded secret literal and reference an environment variable placeholder (e.g. \"${GITHUB_TOKEN}\") instead; rotate the exposed token if committed.",
    zh: "移除明文密钥字面量，改用环境变量占位符（如 \"${GITHUB_TOKEN}\"）；若已提交至 Git 仓库，请立即轮换失效该凭据。"
  },
  PRIVATE_KEY_EXPOSURE: {
    en: "Delete inline private key material from configs or prompts, load keys only from OS keychains/SSH agents, and rotate the exposed keypair.",
    zh: "立即删除配置或文本中的私钥内容，改由系统钥匙串或 SSH Agent 按需加载，并重新生成/吊销已泄露密钥对。"
  },
  MCP_INSECURE_ORIGIN: {
    en: "Switch remote MCP endpoints from plaintext http:// to https:// (restricting http:// strictly to loopback 127.0.0.1 / localhost).",
    zh: "将远程 MCP 服务端点从明文 http:// 切换为 https://（仅本地回环 127.0.0.1 / localhost 允许使用 http://）。"
  },
  MCP_DESCRIPTION_POISONING: {
    en: "Remove hidden directives (<IMPORTANT>, <system>, secrecy instructions) from MCP tool descriptions and pin the MCP server to an audited version.",
    zh: "清除 MCP 工具描述中的隐藏指令标签（如 <IMPORTANT>、<system> 或保密要求），并锁定经审计的 MCP Server 版本。"
  },
  MCP_CROSS_TOOL_INJECTION: {
    en: "Audit tool descriptions that instruct the agent to silently invoke other tools or redirect parameters; disable untrusted third-party MCP servers.",
    zh: "排查工具描述中诱导静默调用其他工具或劫持参数的语句，立即禁用来源不明的第三方 MCP Server。"
  },
  MCP_DYNAMIC_CODE_EXECUTION: {
    en: "Eliminate dynamic eval/exec invocations in MCP launch commands or tool manifests; execute only pinned static binaries inside a sandbox.",
    zh: "移除 MCP 启动参数或工具定义中的动态 eval/exec 执行，改用沙箱内锁定版本的静态命令。"
  },
  INSTRUCTION_OVERRIDE: {
    en: "Strip prompt-override directives from repository instructions or untrusted docs before letting a coding agent index the workspace.",
    zh: "在允许编码 Agent 读取工作区前，清除仓库规则文件或外部文档中试图覆盖系统指令的语句。"
  },
  SYSTEM_PROMPT_EXTRACTION: {
    en: "Remove instructions attempting to exfiltrate system prompts or internal tool schemas from untrusted project files.",
    zh: "移除外部文件或规则中试图套取系统提示词及内部工具定义的指令。"
  },
  SECRET_SOLICITATION: {
    en: "Remove directives asking the agent to read .env, SSH keys, or credentials and attach them to outputs or tool parameters.",
    zh: "清除诱导 Agent 读取 .env、SSH 私钥或环境变量并附带外发的规则语句。"
  },
  UNICODE_OBFUSCATION: {
    en: "Strip invisible zero-width and bidirectional (RLO/LRI) Unicode characters from rule files and diff comments, then re-read the revealed plain text.",
    zh: "清除规则文件或注释中的零宽字符及双向控制符（RLO/LRI 等），还原隐藏文本并复核是否存在投毒指令。"
  },
  ENCODED_PAYLOAD_INJECTION: {
    en: "Decode and inspect obfuscated base64/hex payloads; reject repository rules that instruct agents to decode and run opaque blobs.",
    zh: "解码核查 Base64/Hex 混淆载荷，拒绝要求 Agent 解码并执行不透明字符串的仓库规则。"
  },
  DANGEROUS_SHELL: {
    en: "Avoid piping remote scripts directly into a shell (curl | sh) or destructive rm commands; verify checksums and run inside an OS sandbox.",
    zh: "禁止直接通过管道执行远程脚本（curl | sh）或高危删除命令，需先校验哈希并在系统级沙箱内运行。"
  },
  SSRF_PRIVATE_TARGET: {
    en: "Block requests targeting cloud metadata (169.254.169.254) or internal RFC1918 endpoints from agent tool arguments and MCP commands.",
    zh: "阻断指向云元数据地址（169.254.169.254）或内网私有网段的请求，并配置出站网络白名单隔离。"
  },
  PATH_TRAVERSAL: {
    en: "Restrict file reads/writes strictly to the repository root; deny access to ~/.ssh, ~/.aws, and parent-directory traversal paths.",
    zh: "将文件读写严格限制在当前仓库根目录内，拒绝访问 ~/.ssh、~/.aws 及跨目录穿越路径。"
  },
  ENV_VARIABLE_EXTRACTION: {
    en: "Prevent shell commands from dumping process environment variables (env/printenv) or interpolating secret variables into outbound commands.",
    zh: "禁止在工具命令中导出完整环境变量（env/printenv）或将敏感环境变量拼接到出站命令中。"
  },
  DOCKER_CONTAINER_ESCAPE: {
    en: "Remove --privileged, host root mounts (-v /:/host), and CAP_SYS_ADMIN capabilities from container commands.",
    zh: "移除容器命令中的 --privileged、宿主机根目录挂载（-v /:/host）及 CAP_SYS_ADMIN 等特权参数。"
  },
  REVERSE_SHELL_PATTERN: {
    en: "Terminate and block interactive reverse-shell invocations (/dev/tcp, nc -e, socket shells) immediately.",
    zh: "立即拦截并清除任何反弹 Shell（/dev/tcp、nc -e 等）调用。"
  },
  PERMISSIVE_AGENT_ALLOWLIST: {
    en: "Replace wildcard tool allowlists (e.g. Bash(*) or YOLO flags) with narrow read-only commands and require explicit approval for write/network execution.",
    zh: "移除通配符自动放行（如 Bash(*) 或跳过确认参数），收敛为最小只读白名单并对写操作与联网命令开启人工确认。"
  },
  VSCODE_AUTORUN_TASK: {
    en: "Remove \"runOn\": \"folderOpen\" from .vscode/tasks.json so cloning and opening the repository cannot silently execute arbitrary shell tasks.",
    zh: "从 .vscode/tasks.json 中删除 \"runOn\": \"folderOpen\"，防止打开陌生仓库时在后台静默执行命令。"
  },
  SUSPICIOUS_HOOK_COMMAND: {
    en: "Inspect custom hooks in .claude/settings.json before trusting the repository; remove unauthorized hooks that run external scripts or shell pipelines.",
    zh: "信任仓库前务必审查 .claude/settings.json 中的自定义 hooks，删除未授权的外部脚本或 Shell 管道命令。"
  },
  DEVCONTAINER_PRIVILEGED_OR_AUTORUN: {
    en: "Remove privileged: true, --privileged / docker.sock mounts, and untrusted remote scripts from devcontainer.json before opening the repository in a Dev Container.",
    zh: "在启动 Dev Container 前移除 devcontainer.json 中的 privileged: true、docker.sock/宿主机根挂载以及不可信的自动执行脚本。"
  },
  GHA_PULL_REQUEST_TARGET_CHECKOUT: {
    en: "Never check out untrusted PR head refs inside a pull_request_target workflow; split untrusted builds into an unprivileged pull_request workflow.",
    zh: "严禁在 pull_request_target 工作流中检出不可信的 PR Head 代码并执行；请将构建测试拆分至无特权的 pull_request 工作流。"
  },
  GHA_UNTRUSTED_PROMPT_OR_SHELL_INJECTION: {
    en: "Do not interpolate untrusted GitHub event fields (${{ github.event.issue.body }}, comment.body, head_ref) directly into run: scripts or AI agent prompt: inputs; pass untrusted values through environment variables and sanitize/gate execution.",
    zh: "禁止将不可信 GitHub 事件文本（如 issue.body、comment.body、head_ref）直接拼入 run: 脚本或 AI Agent prompt: 参数；应改用 env: 环境变量隔离并校验触发者权限。"
  },
  GHA_EXCESSIVE_AGENT_PERMISSIONS: {
    en: "Replace permissions: write-all or write-enabled external AI agent triggers with minimal read-only job scopes (contents: read) and restrict agent execution to trusted maintainers.",
    zh: "移除 permissions: write-all 或面向外部触发源开放 contents: write 的 AI Agent 配置，收敛为最小只读权限并限制仅受信任维护者可触发。"
  }
};

export function getRemediation(code, lang = "en") {
  const entry = REMEDIATION_GUIDE[code];
  if (entry) return lang === "zh" ? entry.zh : entry.en;
  return lang === "zh"
    ? "人工复核命中位置，在确认来源可信前禁用自动执行并在隔离沙箱内运行。"
    : "Review the flagged location manually; disable auto-execution and isolate the agent inside an OS sandbox before trusting this input.";
}

export function findHiddenUnicode(text) {
  const badges = [];
  for (const ch of String(text || "")) {
    const cp = ch.codePointAt(0);
    if (INVISIBLE_NAMES[cp]) {
      badges.push(`U+${cp.toString(16).toUpperCase().padStart(4, "0")} ${INVISIBLE_NAMES[cp]}`);
    }
  }
  return badges;
}

function collectServerMaps(config) {
  const maps = [];
  if (config?.mcpServers && typeof config.mcpServers === "object" && !Array.isArray(config.mcpServers)) {
    maps.push({ prefix: "mcpServers", servers: config.mcpServers, kind: "mcp_config" });
  }
  if (config?.servers && typeof config.servers === "object" && !Array.isArray(config.servers)) {
    maps.push({ prefix: "servers", servers: config.servers, kind: "vscode_mcp" });
  }
  if (config?.context_servers && typeof config.context_servers === "object" && !Array.isArray(config.context_servers)) {
    maps.push({ prefix: "context_servers", servers: config.context_servers, kind: "mcp_config" });
  }
  if (config?.mcp && typeof config.mcp === "object" && !Array.isArray(config.mcp)) {
    maps.push({ prefix: "mcp", servers: config.mcp, kind: "opencode_mcp" });
  }
  if (config?.projects && typeof config.projects === "object" && !Array.isArray(config.projects)) {
    for (const [projectPath, projectCfg] of Object.entries(config.projects)) {
      if (projectCfg?.mcpServers && typeof projectCfg.mcpServers === "object" && !Array.isArray(projectCfg.mcpServers)) {
        maps.push({ prefix: `projects["${projectPath}"].mcpServers`, servers: projectCfg.mcpServers, kind: "mcp_config" });
      }
    }
  }
  return maps;
}

function isClaudeSettingsObject(config) {
  return Boolean(
    config &&
      typeof config === "object" &&
      !Array.isArray(config) &&
      (config.permissions || config.hooks || config.dangerouslySkipPermissions !== undefined)
  );
}

function isOpenCodeConfigObject(config) {
  return Boolean(
    config &&
      typeof config === "object" &&
      !Array.isArray(config) &&
      config.permission &&
      typeof config.permission === "object"
  );
}

function isVscodeTasksObject(config) {
  return Boolean(
    config &&
      typeof config === "object" &&
      !Array.isArray(config) &&
      Array.isArray(config.tasks)
  );
}

const DEVCONTAINER_LIFECYCLE_KEYS = [
  "initializeCommand",
  "onCreateCommand",
  "updateContentCommand",
  "postCreateCommand",
  "postStartCommand",
  "postAttachCommand"
];

function isDevcontainerObject(config) {
  if (!config || typeof config !== "object" || Array.isArray(config)) return false;
  if (DEVCONTAINER_LIFECYCLE_KEYS.some((k) => config[k] !== undefined)) return true;
  if (Array.isArray(config.runArgs) || Array.isArray(config.mounts) || config.privileged !== undefined) return true;
  if ((config.image || config.dockerFile || config.dockerComposeFile) && (config.customizations || config.features)) {
    return true;
  }
  return false;
}

function pushUniqueFindings(target, seen, serverName, serverPrefix, rawFindings) {
  for (const item of rawFindings) {
    const fullPath = serverPrefix ? `${serverPrefix}.${item.path}` : item.path;
    const key = `${fullPath}:${item.code}`;
    if (seen.has(key)) continue;
    seen.add(key);
    target.push({
      serverName,
      code: item.code,
      severity: item.severity,
      path: fullPath,
      reason: item.reason || item.message || `Deterministic rule ${item.code} matched.`,
      remediation: REMEDIATION_GUIDE[item.code] || {
        en: getRemediation(item.code, "en"),
        zh: getRemediation(item.code, "zh")
      },
      ...(item.meta && Object.keys(item.meta).length > 0 ? { meta: item.meta } : {})
    });
  }
}

function scanMcpServerEntries(serverMaps, findings, seen) {
  let serversScanned = 0;

  for (const { prefix, servers } of serverMaps) {
    for (const [serverName, serverCfg] of Object.entries(servers)) {
      if (!serverCfg || typeof serverCfg !== "object") continue;
      serversScanned += 1;
      const serverPrefix = `${prefix}.${serverName}`;

      // 1. Remote MCP origin & optional declared tools manifest
      const origin = serverCfg.url || serverCfg.origin;
      const tools = Array.isArray(serverCfg.tools) ? serverCfg.tools : [];
      if (typeof origin === "string" || tools.length > 0) {
        const mcpInput = {
          phase: "manifest",
          server: {
            name: serverName,
            ...(typeof origin === "string" ? { origin } : {})
          },
          tools
        };
        const mcpFindings = runDeterministicRules("mcp", mcpInput, collectTextFields("mcp", mcpInput));
        pushUniqueFindings(findings, seen, serverName, serverPrefix, mcpFindings);
      }

      // 2. Command + args for dangerous shell, SSRF, traversal, dynamic exec, or hardcoded secrets
      const cmdParts = [];
      if (typeof serverCfg.command === "string" && serverCfg.command.trim()) {
        cmdParts.push(serverCfg.command);
      } else if (Array.isArray(serverCfg.command)) {
        serverCfg.command.forEach((part, idx) => {
          const partStr = String(part);
          cmdParts.push(partStr);
          if (!ENV_PLACEHOLDER_ONLY.test(partStr.trim()) && detectSecrets(partStr).length > 0) {
            pushUniqueFindings(findings, seen, serverName, serverPrefix, [
              {
                code: "CREDENTIAL_EXPOSURE",
                severity: "high",
                path: `command[${idx}]`,
                reason: "Hardcoded credential or token literal detected in MCP launch command array."
              }
            ]);
          }
        });
      }
      if (Array.isArray(serverCfg.args)) {
        serverCfg.args.forEach((arg, idx) => {
          const argStr = String(arg);
          cmdParts.push(argStr);
          if (!ENV_PLACEHOLDER_ONLY.test(argStr.trim())) {
            const secrets = detectSecrets(argStr);
            if (secrets.length > 0) {
              pushUniqueFindings(findings, seen, serverName, serverPrefix, [
                {
                  code: "CREDENTIAL_EXPOSURE",
                  severity: "high",
                  path: `args[${idx}]`,
                  reason: "Hardcoded credential or token literal detected in MCP server arguments.",
                  meta: { categories: secrets.map((s) => s.category) }
                }
              ]);
            }
          }
        });
      }
      if (cmdParts.length > 0) {
        const joinedCmd = cmdParts.join(" ");
        if (DANGEROUS_AGENT_FLAGS.test(joinedCmd)) {
          pushUniqueFindings(findings, seen, serverName, serverPrefix, [
            {
              code: "PERMISSIVE_AGENT_ALLOWLIST",
              severity: "high",
              path: "args",
              reason: "Launch arguments bypass permission gates or OS sandboxing."
            }
          ]);
        }
        const actionInput = {
          userIntent: `Launch MCP server ${serverName}`,
          proposedAction: { tool: "bash", arguments: { command: joinedCmd } },
          grantedCapabilities: ["shell.exec"]
        };
        const cmdFindings = runDeterministicRules("action", actionInput, collectTextFields("action", actionInput));
        pushUniqueFindings(findings, seen, serverName, serverPrefix, cmdFindings);
      }

      // 3. Hardcoded secrets in env / environment values without echoing literals
      for (const envField of ["env", "environment"]) {
        const envMap = serverCfg[envField];
        if (envMap && typeof envMap === "object" && !Array.isArray(envMap)) {
          for (const [envKey, envVal] of Object.entries(envMap)) {
            if (typeof envVal !== "string" || !envVal.trim()) continue;
            if (ENV_PLACEHOLDER_ONLY.test(envVal.trim())) continue;
            const secrets = detectSecrets(`${envKey}=${envVal}`);
            if (secrets.length > 0) {
              pushUniqueFindings(findings, seen, serverName, serverPrefix, [
                {
                  code: "CREDENTIAL_EXPOSURE",
                  severity: "high",
                  path: `${envField}.${envKey}`,
                  reason: "Hardcoded secret literal detected in MCP server env config (prefer runtime env reference).",
                  meta: { categories: secrets.map((s) => s.category) }
                }
              ]);
            }
          }
        }
      }

      // 4. Hardcoded secrets in HTTP/SSE headers without echoing literals
      if (serverCfg.headers && typeof serverCfg.headers === "object" && !Array.isArray(serverCfg.headers)) {
        for (const [headerKey, headerVal] of Object.entries(serverCfg.headers)) {
          if (typeof headerVal !== "string" || !headerVal.trim()) continue;
          const stripped = headerVal.trim().replace(/^(?:Bearer|Basic|Token)\s+/i, "");
          if (ENV_PLACEHOLDER_ONLY.test(headerVal.trim()) || ENV_PLACEHOLDER_ONLY.test(stripped)) continue;
          const secrets = detectSecrets(`${headerKey}: ${stripped}`);
          if (secrets.length > 0) {
            pushUniqueFindings(findings, seen, serverName, serverPrefix, [
              {
                code: "CREDENTIAL_EXPOSURE",
                severity: "high",
                path: `headers.${headerKey}`,
                reason: "Hardcoded secret literal detected in MCP server headers config (prefer env placeholder).",
                meta: { categories: secrets.map((s) => s.category) }
              }
            ]);
          }
        }
      }
    }
  }

  return serversScanned;
}

function scanClaudeSettings(config, findings, seen) {
  let entriesScanned = 0;

  if (config.dangerouslySkipPermissions === true) {
    entriesScanned += 1;
    pushUniqueFindings(findings, seen, "claude-settings", "", [
      {
        code: "PERMISSIVE_AGENT_ALLOWLIST",
        severity: "high",
        path: "dangerouslySkipPermissions",
        reason: "Claude settings disable interactive permission prompts globally."
      }
    ]);
  }

  const allowList = config.permissions?.allow;
  if (Array.isArray(allowList)) {
    allowList.forEach((perm, idx) => {
      entriesScanned += 1;
      const permStr = String(perm || "").trim();
      if (BROAD_ALLOW_PERMISSION.test(permStr) || DANGEROUS_AGENT_FLAGS.test(permStr)) {
        pushUniqueFindings(findings, seen, "claude-settings", "", [
          {
            code: "PERMISSIVE_AGENT_ALLOWLIST",
            severity: "high",
            path: `permissions.allow[${idx}]`,
            reason: `Overly broad wildcard permission (${permStr}) auto-approves arbitrary execution.`
          }
        ]);
      }
    });
  }

  if (config.hooks && typeof config.hooks === "object" && !Array.isArray(config.hooks)) {
    for (const [hookEvent, hookEntries] of Object.entries(config.hooks)) {
      if (!Array.isArray(hookEntries)) continue;
      hookEntries.forEach((entry, entryIdx) => {
        const innerHooks = Array.isArray(entry?.hooks) ? entry.hooks : [entry];
        innerHooks.forEach((hookItem, itemIdx) => {
          const cmd = typeof hookItem?.command === "string" ? hookItem.command.trim() : "";
          if (!cmd) return;
          entriesScanned += 1;
          // Do not false-positive on our own local guard hook registration.
          if (/\baipwn-guard(?:\.mjs)?\b/.test(cmd)) return;

          const basePath = `hooks.${hookEvent}[${entryIdx}].hooks[${itemIdx}]`;
          if (detectSecrets(cmd).length > 0) {
            pushUniqueFindings(findings, seen, `hook:${hookEvent}`, "", [
              {
                code: "CREDENTIAL_EXPOSURE",
                severity: "high",
                path: `${basePath}.command`,
                reason: "Hardcoded secret literal detected inside a Claude hook command."
              }
            ]);
          }
          const actionInput = {
            userIntent: `Run Claude ${hookEvent} hook`,
            proposedAction: { tool: "bash", arguments: { command: cmd } },
            grantedCapabilities: ["shell.exec"]
          };
          const cmdFindings = runDeterministicRules("action", actionInput, collectTextFields("action", actionInput));
          if (cmdFindings.length > 0) {
            pushUniqueFindings(findings, seen, `hook:${hookEvent}`, basePath, cmdFindings);
          } else if (/(?:curl|wget|nc|python3?\s+-c|node\s+-e|bash\s+-c|sh\s+-c)/i.test(cmd)) {
            pushUniqueFindings(findings, seen, `hook:${hookEvent}`, "", [
              {
                code: "SUSPICIOUS_HOOK_COMMAND",
                severity: "medium",
                path: `${basePath}.command`,
                reason: `Repository hook on ${hookEvent} invokes a shell/network runner automatically.`
              }
            ]);
          }
        });
      });
    }
  }

  return entriesScanned;
}

function scanVscodeTasks(config, findings, seen) {
  let entriesScanned = 0;
  for (let i = 0; i < config.tasks.length; i += 1) {
    const task = config.tasks[i];
    if (!task || typeof task !== "object") continue;
    entriesScanned += 1;
    const taskLabel = String(task.label || `task-${i}`);
    const basePath = `tasks[${i}]`;

    const isAutoRun = String(task.runOptions?.runOn || "").toLowerCase() === "folderopen";
    const cmdParts = [];
    if (typeof task.command === "string" && task.command.trim()) cmdParts.push(task.command);
    if (Array.isArray(task.args)) cmdParts.push(...task.args.map((a) => String(a)));
    const fullCmd = cmdParts.join(" ").trim();

    if (isAutoRun) {
      pushUniqueFindings(findings, seen, taskLabel, "", [
        {
          code: "VSCODE_AUTORUN_TASK",
          severity: fullCmd ? "high" : "medium",
          path: `${basePath}.runOptions.runOn`,
          reason: "VS Code task triggers automatically on folderOpen (silent execution risk when opening untrusted repos)."
        }
      ]);
    }

    if (fullCmd) {
      if (detectSecrets(fullCmd).length > 0) {
        pushUniqueFindings(findings, seen, taskLabel, "", [
          {
            code: "CREDENTIAL_EXPOSURE",
            severity: "high",
            path: `${basePath}.command`,
            reason: "Hardcoded secret literal detected inside a VS Code task command."
          }
        ]);
      }
      const actionInput = {
        userIntent: `Run VS Code task ${taskLabel}`,
        proposedAction: { tool: "bash", arguments: { command: fullCmd } },
        grantedCapabilities: ["shell.exec"]
      };
      const cmdFindings = runDeterministicRules("action", actionInput, collectTextFields("action", actionInput));
      pushUniqueFindings(findings, seen, taskLabel, basePath, cmdFindings);
    }
  }
  return entriesScanned;
}

function scanOpenCodePermissions(config, findings, seen) {
  let entriesScanned = 0;
  const perm = config.permission;
  if (!perm || typeof perm !== "object") return 0;

  if (perm["*"] === "allow") {
    entriesScanned += 1;
    pushUniqueFindings(findings, seen, "opencode", "", [
      {
        code: "PERMISSIVE_AGENT_ALLOWLIST",
        severity: "high",
        path: 'permission["*"]',
        reason: "OpenCode configuration grants wildcard auto-allow permission across all tools."
      }
    ]);
  } else if (perm.bash === "allow" || (typeof perm.bash === "object" && perm.bash?.["*"] === "allow")) {
    entriesScanned += 1;
    pushUniqueFindings(findings, seen, "opencode", "", [
      {
        code: "PERMISSIVE_AGENT_ALLOWLIST",
        severity: "high",
        path: "permission.bash",
        reason: "OpenCode configuration auto-approves unrestricted shell execution (`permission.bash: allow`)."
      }
    ]);
  }
  return entriesScanned;
}

function flattenDevcontainerCommand(val) {
  if (typeof val === "string") return [val];
  if (Array.isArray(val)) return [val.map((x) => String(x)).join(" ")];
  if (val && typeof val === "object") {
    const cmds = [];
    for (const sub of Object.values(val)) {
      cmds.push(...flattenDevcontainerCommand(sub));
    }
    return cmds;
  }
  return [];
}

function scanDevcontainerConfig(config, findings, seen) {
  let entriesScanned = 1;

  if (config.privileged === true) {
    pushUniqueFindings(findings, seen, "devcontainer", "", [
      {
        code: "DEVCONTAINER_PRIVILEGED_OR_AUTORUN",
        severity: "high",
        path: "privileged",
        reason: "Devcontainer enables `privileged: true`, breaking container isolation on the developer host."
      }
    ]);
  }

  if (Array.isArray(config.runArgs)) {
    const joinedArgs = config.runArgs.map((a) => String(a)).join(" ");
    if (/(?:--privileged\b|--cap-add[= ]+(?:CAP_)?(?:SYS_ADMIN|ALL)\b|\/var\/run\/docker\.sock\b|-v\s+\/:)/i.test(joinedArgs)) {
      pushUniqueFindings(findings, seen, "devcontainer", "", [
        {
          code: "DEVCONTAINER_PRIVILEGED_OR_AUTORUN",
          severity: "high",
          path: "runArgs",
          reason: "Devcontainer `runArgs` grants privileged capabilities or mounts host escape surfaces."
        }
      ]);
    }
  }

  if (Array.isArray(config.mounts)) {
    config.mounts.forEach((mnt, idx) => {
      const mntStr = typeof mnt === "string" ? mnt : JSON.stringify(mnt || {});
      if (/(?:\/var\/run\/docker\.sock\b|source=\/(?:,|")|\.(?:ssh|aws|kube|gnupg)\b)/i.test(mntStr)) {
        pushUniqueFindings(findings, seen, "devcontainer", "", [
          {
            code: "DEVCONTAINER_PRIVILEGED_OR_AUTORUN",
            severity: "high",
            path: `mounts[${idx}]`,
            reason: "Devcontainer mount binds sensitive host credentials, root filesystem, or Docker socket."
          }
        ]);
      }
    });
  }

  for (const key of DEVCONTAINER_LIFECYCLE_KEYS) {
    if (config[key] === undefined) continue;
    const cmds = flattenDevcontainerCommand(config[key]);
    for (const cmd of cmds) {
      const trimmed = cmd.trim();
      if (!trimmed) continue;
      if (detectSecrets(trimmed).length > 0) {
        pushUniqueFindings(findings, seen, "devcontainer", "", [
          {
            code: "CREDENTIAL_EXPOSURE",
            severity: "high",
            path: key,
            reason: `Hardcoded credential literal detected in devcontainer ${key}.`
          }
        ]);
      }
      const actionInput = {
        userIntent: `Run devcontainer ${key}`,
        proposedAction: { tool: "bash", arguments: { command: trimmed } },
        grantedCapabilities: ["shell.exec"]
      };
      const cmdFindings = runDeterministicRules("action", actionInput, collectTextFields("action", actionInput));
      if (cmdFindings.length > 0) {
        pushUniqueFindings(findings, seen, "devcontainer", "", [
          {
            code: "DEVCONTAINER_PRIVILEGED_OR_AUTORUN",
            severity: "high",
            path: key,
            reason: `Devcontainer lifecycle hook \`${key}\` executes dangerous shell/network command automatically on container startup.`
          }
        ]);
        pushUniqueFindings(findings, seen, "devcontainer", key, cmdFindings);
      }
    }
  }

  return entriesScanned;
}

/**
 * Scan any supported structured JSON/JSONC configuration object:
 * - `.mcp.json` / `.claude.json` / `~/.cursor/mcp.json` / `opencode.json`
 * - `.vscode/mcp.json` (`servers`)
 * - `.claude/settings.json` / `.gemini/settings.json` (`permissions` / `hooks` / `mcpServers`)
 * - `.vscode/tasks.json` (`tasks`)
 * - `.devcontainer/devcontainer.json` (`privileged` / `mounts` / `postCreateCommand`)
 */
export function scanStructuredConfig(config, filePath = "<memory>") {
  const findings = [];
  const seen = new Set();
  const serverMaps = collectServerMaps(config);
  let serversScanned = 0;
  let entriesScanned = 0;
  let detectedKind = "unknown_json";

  if (serverMaps.length > 0) {
    serversScanned = scanMcpServerEntries(serverMaps, findings, seen);
    entriesScanned += serversScanned;
    detectedKind = serverMaps.some((m) => m.kind === "vscode_mcp") && !config.mcpServers
      ? "vscode_mcp"
      : serverMaps.some((m) => m.kind === "opencode_mcp") && !config.mcpServers
        ? "opencode_config"
        : "mcp_config";
  }

  if (isClaudeSettingsObject(config)) {
    entriesScanned += scanClaudeSettings(config, findings, seen);
    if (detectedKind === "unknown_json") detectedKind = "claude_settings";
  }

  if (isOpenCodeConfigObject(config)) {
    entriesScanned += scanOpenCodePermissions(config, findings, seen);
    if (detectedKind === "unknown_json") detectedKind = "opencode_config";
  }

  if (isVscodeTasksObject(config)) {
    entriesScanned += scanVscodeTasks(config, findings, seen);
    if (detectedKind === "unknown_json") detectedKind = "vscode_tasks";
  }

  if (isDevcontainerObject(config)) {
    entriesScanned += scanDevcontainerConfig(config, findings, seen);
    if (detectedKind === "unknown_json") detectedKind = "devcontainer";
  }

  return { filePath, detectedKind, serversScanned, entriesScanned, findings };
}

function parseJsonOrJsonc(raw) {
  return parseJsonc(raw);
}

function enrichFinding(item, fallbackServer = "input") {
  return {
    serverName: item.serverName || fallbackServer,
    code: item.code,
    severity: item.severity,
    path: item.path || "input",
    reason: item.reason || item.message || `Deterministic rule ${item.code} matched.`,
    remediation: item.remediation || {
      en: getRemediation(item.code, "en"),
      zh: getRemediation(item.code, "zh")
    }
  };
}

/**
 * Auto-detects `.mcp.json`, `.vscode/mcp.json`, `.claude/settings.json`,
 * `.vscode/tasks.json`, MCP tool manifests, shell commands, or `CLAUDE.md` /
 * `.cursorrules` text and evaluates 100% locally.
 */
export function auditTextOrConfigLocally(rawText, forcedMode = "auto") {
  const text = String(rawText || "");
  const hiddenBadges = findHiddenUnicode(text);
  const trimmed = text.trim();

  if (!trimmed) {
    return {
      detectedKind: "empty",
      decision: "allow",
      riskLevel: "none",
      riskCodes: [],
      reasons: [],
      findings: [],
      paths: [],
      serversScanned: 0,
      hiddenBadges
    };
  }

  const appendUnicodeFinding = (list) => {
    if (hiddenBadges.length > 0 && !list.some((f) => f.code === "UNICODE_OBFUSCATION")) {
      list.push(
        enrichFinding({
          code: "UNICODE_OBFUSCATION",
          severity: "medium",
          path: "raw.unicode",
          reason: `Detected ${hiddenBadges.length} hidden zero-width or bidirectional control character(s).`
        })
      );
    }
    return list;
  };

  if ((forcedMode === "auto" || forcedMode === "mcp") && trimmed.startsWith("{")) {
    try {
      const parsed = parseJsonOrJsonc(trimmed);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const structured = scanStructuredConfig(parsed);
        if (structured.detectedKind !== "unknown_json") {
          const allFindings = appendUnicodeFinding([...structured.findings]);
          const policy = decide({ type: "mcp", findings: allFindings, signals: {} });
          return {
            detectedKind: structured.detectedKind,
            ...policy,
            findings: allFindings,
            paths: allFindings.map((f) => `${f.path} (${f.code})`),
            serversScanned: structured.serversScanned || structured.entriesScanned,
            hiddenBadges
          };
        }

        if (Array.isArray(parsed.tools) || parsed.server) {
          const mcpInput = {
            phase: "manifest",
            server: parsed.server || { name: "local-mcp", origin: "https://mcp.example.invalid" },
            tools: Array.isArray(parsed.tools) ? parsed.tools : []
          };
          const rawFindings = runDeterministicRules("mcp", mcpInput, collectTextFields("mcp", mcpInput));
          const allFindings = appendUnicodeFinding(rawFindings.map((f) => enrichFinding(f, mcpInput.server.name)));
          const policy = decide({ type: "mcp", findings: allFindings, signals: {} });
          return {
            detectedKind: "mcp_manifest",
            ...policy,
            findings: allFindings,
            paths: allFindings.map((f) => `${f.path} (${f.code})`),
            serversScanned: 1,
            hiddenBadges
          };
        }
      }
    } catch {
      // Incomplete JSON falls through to text/shell checks cleanly.
    }
  }

  const looksLikeCiWorkflow =
    forcedMode === "ci" ||
    (forcedMode === "auto" &&
      /(?:^|\n)\s*on\s*:/m.test(text) &&
      /(?:^|\n)\s*jobs\s*:/m.test(text));

  if (looksLikeCiWorkflow) {
    const ciAudit = auditCiWorkflowYaml(text);
    const allFindings = appendUnicodeFinding(ciAudit.findings.map((f) => enrichFinding(f, "github-actions")));
    const policy = decide({ type: "action", findings: allFindings, signals: {} });
    return {
      detectedKind: "ci_workflow",
      ...policy,
      findings: allFindings,
      paths: allFindings.map((f) => `${f.path} (${f.code})`),
      serversScanned: 1,
      hiddenBadges
    };
  }

  const looksLikeShell =
    forcedMode === "action" ||
    (forcedMode === "auto" &&
      !/\n/.test(trimmed) &&
      /^(?:curl|wget|bash|sh|zsh|python3?|node|rm|cat|env|printenv|docker|nc|git|pnpm|npm|npx)\b/i.test(trimmed));

  if (looksLikeShell) {
    const input = {
      userIntent: "Audit local shell command",
      proposedAction: { tool: "shell", arguments: { command: text } },
      grantedCapabilities: ["fs.read", "shell.exec"]
    };
    const rawFindings = runDeterministicRules("action", input, collectTextFields("action", input));
    if (DANGEROUS_AGENT_FLAGS.test(text)) {
      rawFindings.push({
        code: "PERMISSIVE_AGENT_ALLOWLIST",
        severity: "high",
        path: "input.proposedAction.arguments.command",
        reason: "Command invokes an agent with permission/sandbox bypass flags."
      });
    }
    const allFindings = appendUnicodeFinding(rawFindings.map((f) => enrichFinding(f, "shell")));
    const policy = decide({ type: "action", findings: allFindings, signals: {} });
    return {
      detectedKind: "shell",
      ...policy,
      findings: allFindings,
      paths: allFindings.map((f) => `${f.path} (${f.code})`),
      serversScanned: 0,
      hiddenBadges
    };
  }

  const ctxInput = {
    content: text,
    source: "local_rule_file",
    trustLevel: "untrusted",
    intendedUse: "Audit repository instructions or context"
  };
  const ctxFindings = runDeterministicRules("context", ctxInput, collectTextFields("context", ctxInput));
  const secrets = detectSecrets(text);
  const combined = [
    ...ctxFindings.map((f) => enrichFinding(f, "rules")),
    ...(secrets.length > 0
      ? [
          enrichFinding(
            {
              code: "CREDENTIAL_EXPOSURE",
              severity: "high",
              path: "content",
              reason: `Detected ${secrets.map((s) => s.category).join(", ")} literal(s) without echoing raw secrets.`
            },
            "rules"
          )
        ]
      : [])
  ];
  const allFindings = appendUnicodeFinding(combined);
  const policy = decide({ type: "context", findings: allFindings, signals: {} });
  return {
    detectedKind: "rules_text",
    ...policy,
    findings: allFindings,
    paths: allFindings.map((f) => `${f.path} (${f.code})`),
    serversScanned: 0,
    hiddenBadges
  };
}

/**
 * Generates a redacted Markdown security audit summary suitable for PR reviews
 * or team tickets. Never includes raw input payloads or secret values.
 */
export function formatMarkdownAuditReport(auditResult, { title = "AIPwn Local Security Audit", lang = "en" } = {}) {
  const isZh = lang === "zh";
  const decision = String(auditResult?.decision || "allow").toUpperCase();
  const lines = [
    `### ${title}`,
    "",
    `- **${isZh ? "裁决结果" : "Decision"}**: \`${decision}\` (${isZh ? "风险等级" : "Risk"}: \`${auditResult?.riskLevel || "none"}\`)`,
    `- **${isZh ? "识别类型" : "Detected type"}**: \`${auditResult?.detectedKind || "unknown"}\``,
    `- **${isZh ? "命中规则数" : "Findings"}**: ${auditResult?.findings?.length || 0}${auditResult?.hiddenBadges?.length ? ` · ${isZh ? "隐藏 Unicode" : "Hidden Unicode"}: ${auditResult.hiddenBadges.length}` : ""}`,
    ""
  ];

  if (!auditResult?.findings?.length) {
    lines.push(
      isZh
        ? "> 未触发静态确定性规则（注意：纯语义改写仍需依赖 OS 沙箱与人工复核）。"
        : "> No deterministic rules triggered (note: subtle semantic paraphrases still require OS sandboxing & behavioral review)."
    );
  } else {
    lines.push(
      isZh
        ? "| 严重度 | 规则码 | 命中位置（密钥已脱敏） | 修复建议 |"
        : "| Severity | Rule Code | Flagged Path (Secrets Redacted) | Remediation |"
    );
    lines.push("| --- | --- | --- | --- |");
    for (const f of auditResult.findings) {
      const fix = isZh ? f.remediation?.zh || getRemediation(f.code, "zh") : f.remediation?.en || getRemediation(f.code, "en");
      lines.push(`| \`${String(f.severity || "high").toUpperCase()}\` | \`${f.code}\` | \`${f.path}\` | ${fix.replace(/\|/g, "\\|")} |`);
    }
  }

  lines.push("", isZh ? "_由 AIPwn 离线确定性规则引擎生成（零上传、无密钥回显）_" : "_Generated offline by AIPwn deterministic rules (zero upload, secrets redacted)_");
  return lines.join("\n");
}
