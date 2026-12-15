# Security Policy

## Authorized use

FlareTracer is for domains owned by the operator or covered by explicit written authorization. Do not use it to investigate third-party systems without permission.

## Reporting a vulnerability

Report security issues privately to the repository maintainer. Include the affected version, reproduction steps, impact and sanitized logs. Do not publish credentials or private target data.

## Safe operation

- Keep API credentials in environment variables.
- Use `--scope-file` to constrain the target set.
- Treat candidate IPs and confidence labels as leads for manual validation, not proof.
- Keep TLS verification enabled unless a controlled test requires otherwise.
