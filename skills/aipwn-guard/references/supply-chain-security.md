# Supply Chain & Code Change Review (Workflow 07)

Before committing or delivering security-sensitive changes, review diffs across these high-risk triggers:

- **New or altered hooks / tasks**: `.claude/settings.json`, `.claude/hooks/*`, `.vscode/tasks.json`, `.git/hooks/*`.
- **Widened agent permissions**: Newly added `Bash(*)`, `--dangerously-skip-permissions`, `approval_policy = "never"`, or `danger-full-access`.
- **New or altered MCP servers**: Unencrypted remote `http://` URLs, hardcoded tokens, or unpinned `npx -y` commands.
- **New external dependencies or install scripts**: `postinstall` hooks, `curl | sh` installers, or floating unpinned GitHub Action tags without commit SHA or version verification.
- **Disabled security controls**: Removed CI security checks, blanket `.aipwn/ignore.yml` rules, or expired suppressions.
- **Secret commits**: Check staged changes to ensure no real credentials or private keys enter git history.
