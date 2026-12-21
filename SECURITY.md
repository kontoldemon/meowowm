# Security Policy

## Scope

Cowrie-X is a defensive SSH honeypot designed to run in isolated lab, cloud, or DMZ environments.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities (such as sandbox escapes, host command execution, path traversal in the VFS or download quarantine, or denial-of-service crashes).

Instead, report the issue privately via GitHub Security Advisories on this repository with:

1. A description of the vulnerability and affected module.
2. Steps to reproduce or a minimal proof of concept.
3. Any suggested mitigation.

## Deployment Hardening Notes

- Run Cowrie-X as a non-root user (the included `Dockerfile` uses an unprivileged `cowriex` user).
- Bind management SSH on a separate port and restrict it with host/network firewalls.
- Never execute files saved under `var/lib/cowrie-x/downloads/`.
