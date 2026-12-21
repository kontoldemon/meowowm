<p align="center">
  <img src="assets/cowrie-x-banner.png" alt="Cowrie-X Banner" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/license-MIT-10B981?style=for-the-badge" alt="MIT License" />
  <img src="https://img.shields.io/badge/protocol-AsyncSSH%20%2B%20SFTP-0EA5E9?style=for-the-badge" alt="AsyncSSH + SFTP" />
  <img src="https://img.shields.io/badge/telemetry-JSONL%20%7C%20Wazuh%20%7C%20ELK%20%7C%20Splunk-6366F1?style=for-the-badge" alt="SIEM Ready" />
</p>

# Cowrie-X

A lightweight, standalone, next-generation **AsyncSSH honeypot** inspired by Cowrie's interaction model, built from the ground up with native **HASSH client fingerprinting**, **homoglyph-normalized MITRE ATT&CK mapping**, **IsolationForest anomaly detection**, **evidence-based session risk scoring**, **SFTP payload quarantine**, and an optional **API-key hybrid LLM Virtual File System (VFS)**.

> **Note:** Cowrie-X is an independent open-source clean-room Python honeypot and is not affiliated with the upstream Cowrie project.

## Architecture

```mermaid
flowchart LR
    A["Internet Attacker (SSH / SFTP / HTTP / DNS)"] --> B["AsyncSSH & SFTP Sensor"]
    B --> C["HASSH Fingerprint + Rate Limiter"]
    B --> D["Hybrid VFS + Optional API-Key LLM"]
    B --> E["SHA256 Payload Quarantine"]
    C --> F["MITRE ATT&CK (61 Homoglyphs) + IsolationForest"]
    D --> F
    F --> G["Evidence-Based Risk Scorer (0-100)"]
    G --> H["EventBus: JSONL / Cowrie-Compat / Webhook / Syslog"]
    H --> I["CLI stats & asciinema replay / Wazuh / ELK / Splunk"]
```

## Key Features

- **Zero-Dependency Local Execution:** Runs as a single async Python process or single Docker container with **JSONL structured logs** and **TTY session recordings** out of the box (no required database, Redis, or web dashboard).
- **HASSH Client Identity Fingerprinting:** Parses clear-text `SSH_MSG_KEXINIT` algorithm lists into 32-character MD5 fingerprints matched against 33 known SSH client and botnet signatures (with optional automatic drop mode).
- **Realistic Anti-Fingerprinting Controls:** Rejects the first password attempt by default (`auth_accept_after: 2`), applies a realistic `80 ms` interactive banner delay, and enforces per-IP rate limits (`30/IP/min`).
- **Hybrid Deceptive VFS + Optional API-Key LLM Fallback:** Fast in-memory Linux VFS with 8 canary honey-tokens (`.aws/credentials`, `.ssh/id_rsa`, `prod_backup_credentials.txt`, `.env`, etc.) plus optional API-key LLM fallback (OpenAI, DeepSeek, Gemini, Groq, Anthropic, or custom OpenAI-compatible endpoints) with an 8-second timeout and hourly call budget.
- **SFTP Binary Upload Quarantine & Download URL Capture:** Safely intercepts `wget`/`curl`/`tftp` payload URLs and quarantines SFTP-uploaded attacker files by SHA256 under `var/lib/cowrie-x/downloads/` without ever executing them.
- **Optional HTTP & DNS Deception Traps:** Zero-dependency opt-in HTTP (`/.env`, `/wp-login.php`) and UDP DNS decoy listeners (`protocols.http` / `protocols.dns`, disabled by default).
- **MITRE ATT&CK + 61-Entry Homoglyph Normalization:** Normalizes Unicode lookalikes before matching 27 command patterns across 22 MITRE ATT&CK techniques.
- **Evidence-Based Session Risk Scoring (0-100) + IsolationForest ML:** Scores each MITRE technique once per session to avoid false-positive noise inflation, paired with a persistent 16-feature `IsolationForest` anomaly detector.
- **Pluggable Alert Outputs & SIEM Ready:** JSONL (`cowriex` or `cowrie`-compatible format), Console, optional HTTP Webhook (Slack/Discord/SIEM), optional UDP Syslog, and ready-to-use Wazuh SIEM rules under `integrations/wazuh/`.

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
cowrie-x run -c configs/cowrie-x.yaml                      # Start SSH honeypot
cowrie-x run -c configs/profiles/iot-router.yaml           # Run with IoT router persona
cowrie-x init-config -o my-config.yaml                     # Generate default YAML config
cowrie-x stats var/log/cowrie-x/events.jsonl               # Summarize IPs, HASSH, MITRE, URLs
cowrie-x replay var/log/cowrie-x/tty/<id>/tty.log --timed  # Timed terminal replay
cowrie-x replay var/log/cowrie-x/tty/<id>/tty.log --asciinema session.cast
cowrie-x version                                           # Show version
```

## License

MIT License. See [LICENSE](LICENSE).
