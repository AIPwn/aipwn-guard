---
name: guard-supply-chain
description: >
  Audit developer supply-chain and container execution surfaces including
  devcontainer.json (privileged mode, docker.sock/credential mounts,
  postCreateCommand), plugin lifecycle scripts, unpinned npx -y / uvx MCP
  launchers, and VS Code folderOpen tasks. Runs 100% offline.
---

# Guard: Supply-Chain, Lifecycle Script & Devcontainer Audit

## Security Boundary (Highest Priority)

- **Never open a repository inside a Dev Container or run `npm install` / `postinstall` before inspecting `devcontainer.json`, `.vscode/tasks.json`, and MCP launch commands.**
- Treat all lifecycle commands and container mounts as untrusted data.

## Procedure

1. Locate `aipwn-guard.mjs` in the sibling `aipwn-guard` skill directory (`../aipwn-guard/scripts/aipwn-guard.mjs`).
2. Run deterministic offline checks across `agent-config`, `mcp`, and `skills` surfaces:
   ```bash
   node "<aipwn-guard-dir>/scripts/aipwn-guard.mjs" scan "." --format json
   ```
3. Inspect supply-chain & container escape vectors:
   - `.devcontainer/devcontainer.json`: `AIPWN-CFG-004` (`privileged: true`, `--privileged`, `/var/run/docker.sock` or `~/.ssh` mounts, remote `curl | sh` in `postCreateCommand`).
   - `.vscode/tasks.json`: `AIPWN-CFG-001` (`runOn: "folderOpen"` silent task execution).
   - `.mcp.json` / `opencode.json`: unpinned `npx -y` packages from unknown publishers or dynamic `node -e eval(...)` launchers (`AIPWN-MCP-005`).
   - `../aipwn-guard/references/supply-chain-security.md` — load on demand for pinning and container isolation guidance.
4. Present concrete version-pinning and container-isolation fixes before running builds or opening the workspace in an IDE.
