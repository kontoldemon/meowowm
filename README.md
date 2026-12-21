# Cowrie-X

A lightweight, standalone, next-generation **AsyncSSH honeypot** inspired by Cowrie's interaction model, built from the ground up with native **HASSH client fingerprinting**, **homoglyph-normalized MITRE ATT&CK mapping**, **IsolationForest anomaly detection**, **evidence-based session risk scoring**, and an optional **hybrid LLM Virtual File System (VFS)**.

> **Note:** Cowrie-X is an independent open-source clean-room Python honeypot and is not affiliated with the upstream Cowrie project.

## Key Features

- **Zero-Dependency Local Execution:** Runs as a single async Python process or single Docker container with **JSONL structured logs** and **TTY session recordings** out of the box (no required database, Redis, or web dashboard).
- **HASSH Client Identity Fingerprinting:** Parses clear-text `SSH_MSG_KEXINIT` algorithm lists into 32-character MD5 fingerprints matched against 33 known SSH client and botnet signatures (with optional automatic drop mode).
- **Realistic Anti-Fingerprinting Controls:** Rejects the first password attempt by default (`auth_accept_after: 2`), applies a realistic `80 ms` interactive banner delay, and enforces per-IP rate limits (`30/IP/min`).
- **Hybrid Deceptive VFS + Optional LLM Fallback:** Fast in-memory Linux VFS with 8 canary honey-tokens (`.aws/credentials`, `.ssh/id_rsa`, `prod_backup_credentials.txt`, `.env`, etc.) plus optional OpenAI-compatible / DeepSeek / Ollama LLM fallback with an 8-second timeout and hourly call budget.
- **MITRE ATT&CK + 61-Entry Homoglyph Normalization:** Normalizes Unicode lookalikes before matching 27 command patterns across 22 MITRE ATT&CK techniques.
- **Evidence-Based Session Risk Scoring (0–100) + IsolationForest ML:** Scores each MITRE technique once per session to avoid false-positive noise inflation, paired with a persistent 16-feature `IsolationForest` anomaly detector.
- **Pluggable Alert Outputs:** JSONL file, Console, optional HTTP Webhook (Slack/Discord/SIEM), and optional UDP Syslog.

## Quick Start

### Local Python (3.11+)

```bash
git clone <your-repo-url>
cd cowrie-x
pip install -e .
cowrie-x run
```

By default, Cowrie-X:
1. Auto-generates an Ed25519 SSH host key at `var/lib/cowrie-x/ssh_host_ed25519_key`.
2. Listens for SSH connections on `0.0.0.0:2222`.
3. Writes structured JSONL events to `var/log/cowrie-x/events.jsonl` and TTY logs to `var/log/cowrie-x/tty/`.

### Docker

```bash
docker compose up -d
```

### CLI Commands

```bash
cowrie-x run -c configs/cowrie-x.yaml   # Start SSH honeypot
cowrie-x init-config -o my-config.yaml   # Generate default YAML config
cowrie-x replay var/log/cowrie-x/tty/... # Print a recorded TTY log
cowrie-x version                         # Show version
```

## License

MIT License. See [LICENSE](LICENSE).
