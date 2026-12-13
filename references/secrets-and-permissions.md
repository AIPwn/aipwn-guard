# Secrets & Permissions Protection (Workflow 06)

## Detection & Context Discipline

- **Hardcoded literals**: Flag AWS (`AKIA...`), GitHub (`ghp_...`), OpenAI (`sk-...`), Slack (`xox...`), Stripe, JWTs, PEM private keys, and prefixed credential assignments (`GITHUB_TOKEN=...`). Never echo raw secret values in reports or chats.
- **Sensitive file access**: Flag unauthorized reads of `.env`, `.env.local`, `~/.ssh/id_rsa`, `~/.aws/credentials`, `.netrc`, and `/etc/passwd`.
- **Benign templates vs. real secrets**: Committed placeholder files (`.env.example`, `.env.sample`, `.env.template`) and runtime placeholders (`"${API_KEY}"`) are normal engineering patterns and should not be falsely flagged.
- **Secret usage paths**: Assess *why* a command touches credentials, *where* data flows (local process vs. external URL/webhook/git commit), and whether the user explicitly authorized the operation.
