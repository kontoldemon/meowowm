# Cowrie-X — Agent Context & Development Handoff

Last updated: 2026-12-21. Read this file first before making changes in this repository.

## 1. Project Identity & Vision

- **Project Name:** `cowrie-x` (Python package: `cowriex`, CLI: `cowrie-x`)
- **Repository Location:** `C:\Users\RADZ\project io\cowrie-x` (completely separate from the academic FYP repository)
- **License:** MIT
- **Mission:** A lightweight, standalone, open-source **AsyncSSH honeypot** inspired by Cowrie's interaction model, enhanced with native **HASSH client fingerprinting**, **homoglyph-normalized MITRE ATT&CK mapping**, **IsolationForest anomaly detection**, **evidence-based session risk scoring (0–100)**, and an optional **hybrid LLM Virtual File System (VFS)**.
- **Core Design Rule:** **Pure sensor only.** No web dashboard, no Admin REST API, no mobile app, no mandatory Redis/ClickHouse/cloud vendor lock-in. A user must always be able to run `cowrie-x run` or `docker compose up` with zero external services and get structured JSONL logs + TTY session recordings out of the box.

## 2. Hard Boundaries (Never Violate)

- **Zero brand leakage:** Do not introduce `CloudSentinel`, `USAS`, university/student IDs, personal emails, Azure/Vercel staging URLs, or FYP report references anywhere in code, configs, tests, or git history.
- **Zero-dependency default:** Optional integrations (LLM fallback, GeoIP2 `.mmdb`, Webhook, Syslog, optional DNS/HTTP traps) must stay **opt-in** via `configs/cowrie-x.yaml` or environment variables.
- **No real host execution:** Never execute attacker commands on the host OS. Use the in-memory `VirtualFileSystem`, command registry, deterministic mock, optional LLM fallback (with strict timeout & hourly budget), or an isolated no-network Docker/gVisor sandbox.
- **Independent open-source attribution:** Keep the README notice stating Cowrie-X is an independent clean-room Python honeypot inspired by Cowrie and not affiliated with the upstream Cowrie project.

## 3. Current Architecture & File Map

```text
cowrie-x/
├── AGENTS.md                   # This agent context & roadmap file
├── README.md                   # Public open-source documentation
├── LICENSE                     # MIT License
├── pyproject.toml              # Python 3.11+ packaging & `cowrie-x` CLI entrypoint
├── Dockerfile                  # Non-root single-container image
├── docker-compose.yml          # One-command local deployment
├── configs/
│   └── cowrie-x.yaml           # Default YAML config (SSH :2222, JSONL + TTY enabled)
├── src/cowriex/
│   ├── config.py               # Pydantic YAML + `COWRIEX_*` / `LLM_*` env loader
│   ├── server.py               # Standalone AsyncSSH runner (auto-generates Ed25519 host key)
│   ├── cli.py                  # CLI: `run`, `init-config`, `replay`, `version`
│   ├── outputs.py              # Pluggable EventBus: JSONL, Console, optional Webhook & UDP Syslog
│   ├── scoring.py              # Evidence-based session risk scorer (0-100) + critical TTP tagging
│   ├── hassh.py                # 33-signature HASSHDNA database & client classifier
│   ├── mitre.py                # 61-entry HOMOGLYPH_MAP, 27 regex patterns, 22 MITRE ATT&CK TTPs
│   ├── anomaly.py              # 16-feature IsolationForest detector with JSON state persistence
│   ├── geoip.py                # Optional MaxMind GeoIP2 lookup
│   ├── vfs.py                  # In-memory Linux VFS + 8 generic enterprise canary honey-tokens
│   ├── vfs_agent.py            # Optional API-key LLM fallback (OpenAI/DeepSeek/Gemini/Groq, 8s cap)
│   ├── sandbox.py              # Optional Docker/gVisor sandbox wrapper
│   ├── honeyfs_seed.py         # Exports generated VFS tree to disk
│   ├── commands/               # Realistic Linux command registry (`ls`, `cat`, `id`, `uname`, etc.)
│   └── sensor/
│       ├── ssh.py              # CowrieXSSHServer (2nd-attempt realistic auth, HASSH monitor/drop)
│       ├── session.py          # CowrieXSession (80 ms banner delay, registry -> VFS/LLM fallback)
│       ├── fingerprint.py      # SSH_MSG_KEXINIT HASSH extractor
│       ├── limits.py           # Per-IP (30/min) & global (200) connection rate limiter
│       └── tty.py              # TTY input/output recorder + binary fuzz detector
└── tests/
    └── test_cowriex_core.py    # Unit + live AsyncSSH end-to-end smoke tests
```

## 4. Development & Verification Commands

```powershell
# Install editable with dev tools
pip install -e ".[dev]"

# Run test suite (includes live ephemeral-port AsyncSSH handshake/login/command test)
$env:PYTHONPATH="src"; python -m pytest -v

# Run honeypot locally
cowrie-x run -c configs/cowrie-x.yaml

# Lint
ruff check src tests
```

## 5. Recommended Upgrade Roadmap (For Next Agents)

Already implemented in v0.2.0:
- Standalone AsyncSSH server (`gss_host=None` for fast Windows/offline startup), HASSH, MITRE ATT&CK, IsolationForest, evidence-based risk scorer (0-100), hybrid API-key LLM VFS fallback.
- Safe `wget`/`curl`/`tftp` download URL interception (`cowriex.session.file_download`), SFTP binary upload capture (`src/cowriex/sensor/sftp.py`), and SHA256 artifact quarantine (`src/cowriex/sensor/downloads.py`).
- Optional zero-dependency HTTP (`/.env`, `/wp-login.php`) and UDP DNS deception traps (`src/cowriex/protocols/`, off by default).
- Cowrie-compatible JSONL output mode (`output.format: cowrie`) plus ready-to-use Wazuh SIEM rules (`integrations/wazuh/`).
- CLI `cowrie-x stats` log analytics and `cowrie-x replay --timed` / `--asciinema` v2 `.cast` export.
- OS persona profiles under `configs/profiles/` (`ubuntu-cloud.yaml`, `alpine-container.yaml`, `iot-router.yaml`).
- GitHub Actions CI (`.github/workflows/ci.yml`), `CONTRIBUTING.md`, and `SECURITY.md`.

Next prioritized upgrades:

1. **Splunk / ELK Dashboards (`integrations/`):** Add prebuilt Kibana/OpenSearch index templates and Splunk field extractions under `integrations/`.
2. **High Test Coverage (>= 90%):** Expand unit tests across `commands/`, `vfs.py`, `vfs_agent.py`, and `hassh.py` to enforce a `>= 90%` coverage gate in CI.
3. **Multi-Arch Docker Release Workflow:** Publish `ghcr.io` `linux/amd64` and `linux/arm64` container images on git tags.
4. **LLM Provider Guardrails:** Keep LLM integration strictly API-key configurable (OpenAI, DeepSeek, Gemini, Groq, Anthropic, or custom OpenAI-compatible endpoints via `llm.api_key` / `LLM_API_KEY`); do not bundle local model runtimes like Ollama.

## 6. Known Notes for Next Agent

- `test_live_asyncssh_honeypot_end_to_end` passes `config=None` to `asyncssh.connect(...)` on Windows to avoid permission issues reading user `.ssh/config`.
- Keep `C:\Users\RADZ\project io\cowrie-x` as its own clean Git repository (`git init`) when ready to push to a public GitHub repo.
