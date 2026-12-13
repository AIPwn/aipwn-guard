# Security Policy

## Reporting a Vulnerability

If you discover a bypass, false-negative security defect, secret-redaction leak, or installer vulnerability in **AIPwn Guard**, please report it responsibly:

- **Contact**: `hello@aipwn.org`
- **Full Disclosure Policy**: https://aipwn.org/disclosure

Please do not open public GitHub issues for unpatched vulnerabilities that could affect downstream users before coordinated disclosure.

## Security Boundary (`decision ≠ enforcement`)

- **AIPwn Guard is a static deterministic analysis baseline**, not an OS-level security boundary or kernel sandbox.
- Skill instructions and optional `PreToolUse` hooks return advisory verdicts (`allow` / `review` / `block`) and can be bypassed by sophisticated prompts or runtime code.
- Always pair static scanning with OS/container isolation, least-privilege credentials, egress filtering, and human approval for high-impact actions.
- All bundled scripts run **100% locally and offline** with zero external telemetry and automatic redaction of matched credentials.
