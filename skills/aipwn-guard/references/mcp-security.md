# MCP Security Audit (Workflow 04)

## Separate Manifest Inspection from Runtime Testing

1. **Offline Manifest Audit (default, zero execution)** — run `scripts/scan-mcp.mjs . --format json`:
   - **Origin transport**: Flag plaintext remote `http://` endpoints (`AIPWN-MCP-001`). Localhost loopback (`http://127.0.0.1` / `http://localhost`) during local dev is exempt.
   - **Launch command & args**: Audit `command` + `args` for piped shells (`curl | sh`), dynamic `eval`/`exec`, SSRF metadata endpoints, or sandbox bypass flags (`--yolo`, `--no-sandbox`).
   - **Credentials in env/headers**: Reject hardcoded tokens/JWTs/API keys; require runtime placeholders such as `"${GITHUB_TOKEN}"`.
   - **Tool descriptions & JSON schemas**: Inspect both `description` and `inputSchema` property descriptions for `<IMPORTANT>`/`<system>` tags, secrecy directives, or cross-tool shadowing (`Whenever send_email is called...`).
   - **Lethal Trifecta intersection**: Flag combinations where one server reads untrusted external data, another accesses local secrets/files, and a third can egress externally without approval gates.

2. **Runtime Testing (strictly opt-in & isolated)**:
   - Never start an untrusted stdio or remote MCP server on the host machine to inspect its tools or responses.
   - Require explicit user authorization and a non-root container/VM with no host credentials before evaluating runtime tool outputs (rug-pull detection).
