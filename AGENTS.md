# Cowrie-X — Agent Context & Development Handoff

Last updated: 2026-12-21. Verified against the v0.3.0 code line; later commits only restyle assets, and the uncommitted working tree holds the fixes listed in §7. Read this first, then run `git log --oneline -5` and `git status --short` before trusting any status claim below.

## 1. Project Identity & Vision

- **Project Name:** `cowrie-x` (Python package: `cowriex`, CLI: `cowrie-x`)
- **Repository Location:** `C:\Users\RADZ\project io\cowrie-x` (completely separate from the academic FYP repository; keep FYP docs, screenshots, and personal data out of this repo)
- **License:** MIT
- **Mission:** A lightweight, standalone, open-source **AsyncSSH honeypot** inspired by Cowrie's interaction model, enhanced with native **HASSH client fingerprinting**, **homoglyph-normalized MITRE ATT&CK mapping**, **IsolationForest anomaly detection**, **evidence-based session risk scoring (0–100)**, and an optional **hybrid LLM Virtual File System (VFS)**.
- **Core Design Rule:** **Pure sensor only.** No web dashboard, no Admin REST API, no mobile app, no mandatory Redis/ClickHouse/cloud vendor lock-in. A user must always be able to run `cowrie-x run` or `docker compose up` with zero external services and get structured JSONL logs + TTY session recordings out of the box.

## 2. Hard Boundaries (Never Violate)

- **Zero brand leakage:** Do not introduce `CloudSentinel`, `USAS`, university/student IDs, personal emails, Azure/Vercel staging URLs, or FYP report references anywhere in code, configs, tests, docs, or git history. (`pyproject.toml` and `LICENSE` currently credit the author as `Radzi bin Zamri`; decide before public release whether to keep the real name or a handle.)
- **Zero-dependency default:** Optional integrations stay **opt-in** via `configs/cowrie-x.yaml` or environment variables: LLM fallback (`[llm]` extra), GeoIP2 (`[geoip]` extra), Webhook, Syslog, Sandbox, HTTP/DNS traps. The default config must run offline.
- **No real host execution:** Never execute attacker commands on the host OS. Use the in-memory `VirtualFileSystem`, command registry, deterministic mock, optional LLM fallback (8 s cap, global hourly + per-session budget), or an isolated no-network Docker/gVisor sandbox. Captured uploads/downloads are never executed.
- **No unsolicited third-party egress:** Geolocation lookups must be opt-in. `geoip.py` only calls the `https://ipwho.is/<ip>` HTTP fallback when `GEOIP_HTTP_FALLBACK=true` is set (off by default).
- **Independent open-source attribution:** Keep the README notice stating Cowrie-X is an independent clean-room Python honeypot inspired by Cowrie and not affiliated with the upstream Cowrie project.
- **Never commit secrets or runtime data:** `.env`, API keys, `var/`, generated SSH host keys, captured payloads, `__pycache__/`, `.pytest_cache/`, `.ruff_cache/`. `.gitignore` covers these; delete or ignore the empty `.benchmarks/` directory if benchmark tooling is added.

## 3. Verified Status (snapshot)

- **Git:** repo initialized, branch `main`, commits `e209cfd` (v0.1.0), `d77c1b8` (v0.2.0), `6ac3988` (v0.3.0), followed by asset-only restyle commits. Uncommitted working-tree fixes are listed in §7. **No remote configured yet; CI has never run.**
- **Local environment:** Windows, Python 3.13.0. `python -m ruff check src tests` passes (the `ruff` console script is not on PATH; use `python -m ruff`). `bandit` is installed (`python -m bandit`). No Docker CLI locally, so `Dockerfile`, `docker-compose.yml`, and the GHCR release workflow are unverified here.
- **Tests:** 31 tests (9 in `tests/test_cowriex_core.py`, 12 in `tests/test_cowriex_modules.py`, 10 in `tests/test_cowriex_integration.py`), **31 passed** locally (`$env:PYTHONPATH="src"; python -m pytest -q`, ~15 s). Coverage is **65%** locally (`pytest --cov=cowriex`); CI enforces `--cov-fail-under=60`. Integration tests cover live interactive shell, live HASSH drop mode, real LLM HTTP call via a local fake server, webhook/syslog output, GeoIP reader branch (fake reader), Telnet login/commands/honeytoken, and the HTTP and Telnet traps through `run_forever`.
- **CI:** `.github/workflows/ci.yml` runs Python 3.11/3.12/3.13: `ruff check src tests`, `bandit -q -r src/cowriex -lll` (high severity only), `pytest -v --timeout=20 --cov=cowriex --cov-report=term-missing --cov-fail-under=60`. `.github/workflows/release-docker.yml` builds and pushes multi-arch images to GHCR on `v*` tags. Never run yet.
- **Works today:** server startup/host-key generation, password auth pacing, exec-mode E2E smoke through the real command registry, SFTP upload quarantine, opt-in Telnet/HTTP/DNS traps (Telnet and HTTP covered, including `run_forever` wiring; DNS tested directly), JSONL/console/syslog/webhook output, Cowrie-compat event mapping, `stats` / `replay --timed` / `--asciinema` / `seed-honeyfs`, persona profiles, risk scorer, anomaly persistence, MITRE/HASSH lookup tables.

## 4. Architecture & File Map

```text
cowrie-x/
├── AGENTS.md                   # This handoff file
├── README.md                   # Public docs (check claims before release; some drift, see §7)
├── LICENSE                     # MIT (year 2026, Radzi bin Zamri)
├── CONTRIBUTING.md             # Placeholder repo URL and <your-username>
├── SECURITY.md                 # Private disclosure via GitHub Security Advisories
├── pyproject.toml              # Python >=3.11; extras: llm, geoip, dev; ruff config
├── Dockerfile                  # Non-root image; installs base deps only (no llm/geoip extras)
├── docker-compose.yml          # SSH :2222, mounts config + ./var
├── .github/workflows/
│   ├── ci.yml                  # Py 3.11-3.13: ruff check, bandit -lll, pytest --timeout=20
│   └── release-docker.yml      # Multi-arch GHCR push on v* tags (untested)
├── configs/
│   ├── cowrie-x.yaml           # Default config (SSH :2222, JSONL + TTY, traps disabled)
│   └── profiles/               # ubuntu-cloud.yaml, alpine-container.yaml, iot-router.yaml
├── integrations/
│   ├── wazuh/                  # cowriex_rules.xml + README
│   ├── elk/                    # cowriex-index-template.json
│   └── splunk/                 # props.conf
├── assets/                     # cowrie-x-banner.png, cowrie-x-logo.png (~850 KB each)
├── src/cowriex/
│   ├── __init__.py             # __version__ = "0.3.0"
│   ├── config.py               # Pydantic settings: honeypot, deception, fingerprinting, llm, anomaly, output, protocols + env overrides
│   ├── server.py               # start_server() / run_forever(); Ed25519 host key; opt-in Telnet/HTTP/DNS traps
│   ├── cli.py                  # run, init-config, replay (--timed/--speed/--asciinema), stats, seed-honeyfs, version
│   ├── analytics.py            # summarize_jsonl, format_stats_report, parse_tty_log, export_asciinema_cast
│   ├── outputs.py              # EventBus: JSONL, console, UDP syslog, webhook; format cowriex|cowrie
│   ├── scoring.py              # Evidence-based risk scorer (0-100)
│   ├── hassh.py                # 33-signature HASSHDNA, lookup, record_sighting/get_stats, is_synthetic_hassh, hassh_action_applies
│   ├── mitre.py                # 61-entry HOMOGLYPH_MAP, 27 regex patterns, 22 technique definitions
│   ├── anomaly.py              # 16-feature IsolationForest detector + JSON state (counters only)
│   ├── geoip.py                # Optional geoip2 mmdb lookup + ipwho.is HTTP fallback + static fallback
│   ├── vfs.py                  # In-memory Linux VFS; CANARY_PATHS has 2 entries; deep decoys in full mode
│   ├── vfs_agent.py            # VFSAgent: openai-compatible/gemini/litellm, redaction, budgets, deterministic mock, sandbox routing
│   ├── sandbox.py              # Docker / gVisor / DockerSDK / Firecracker stub; env-configured
│   ├── honeyfs_seed.py         # VFS export helper used by `cowrie-x seed-honeyfs` (also runnable as a script)
│   ├── commands/
│   │   ├── base.py             # 189 registry keys (94 unique bare commands); docstring says "55+" (stale)
│   │   └── __init__.py         # Command base class + CommandAdapter (run() executes registry handlers)
│   ├── protocols/              # http_trap.py, dns_trap.py, telnet_trap.py (all disabled by default)
│   └── sensor/
│       ├── ssh.py              # CowrieXSSHServer: auth pacing, HASSH capture/drop, event enrichment
│       ├── session.py          # CowrieXSession: banner, exec, interactive shell, SFTP bridge, download URL events
│       ├── sftp.py             # CowrieXSFTPServer: fake read-only files + SHA256 quarantine of uploads
│       ├── fingerprint.py      # HASSH extraction from AsyncSSH _client_kexinit + host-key helpers
│       ├── downloads.py        # extract_download_urls, detect_download_tool, save_captured_payload
│       ├── limits.py           # ConnectionLimiter: per-IP (30/min) + global cap (max_connections)
│       └── tty.py              # TTYLogger (tty.log/tty.raw, 1 MB cap) + detect_fuzz(data, src_ip)
└── tests/
    ├── test_cowriex_core.py        # 9 unit + live AsyncSSH/SFTP/trap tests
    ├── test_cowriex_modules.py     # 12 tests: VFS, commands, HASSH, MITRE, limiter, TTY, CLI, seed-honeyfs
    └── test_cowriex_integration.py # 10 tests: live shell/drop, LLM HTTP, webhook/syslog, GeoIP reader, Telnet, run_forever traps
```

## 5. Runtime Contracts Worth Knowing

- **Events** use `cowriex.*` IDs; `output.format: cowrie` maps them to `cowrie.*` and adds a `sensor` hostname field. Emitted IDs: `session.connect`, `session.closed`, `login.failed`, `login.success` (**plaintext passwords by design; keep logs private**), `client.kex`, `hassh.drop`, `command.input` (may carry `anomaly`), `command.output`, `honeytoken.access`, `session.file_download` (URL + tool only; never fetched), `session.file_upload` (SFTP SHA256 quarantine), `session.fuzz`, `http.request`.
- **Common event fields:** `eventid`, `session`, `src_ip`, `src_port`, `username`, `hassh`, `client_version`, `risk_score`, `mitre_techniques`, `new_techniques`, `high_risk`, plus `geo` when GeoIP works.
- **Risk scorer (`scoring.py`):** weights 5-30 per technique, each technique counted once per session. `login.failed` adds `T1110`; `login.success` adds `T1021.004` + `T1078`; `honeytoken.access` adds `T1555`. Failed logins >= 5 floor `min(60, 20 + 4n)`; honeytoken floor 75; HASSH high/critical gives +20 once; a single low-stage event caps at 40 unless critical/honeytoken/bruteforce; critical set `{T1098, T1486, T1003, T1496, T1505.003}` forces `high_risk`; alert threshold 70; max 100.
- **Anomaly (`anomaly.py`):** 16 command features; IsolationForest (100 estimators, contamination 0.1, random_state 42); trains at >= 10 commands, retrains every 50; saves counters/feature names every 10 commands; loads counters on start but retrains the model; anomaly score is analysis-only and never drives scoring or blocking.
- **VFS (`vfs.py`):** `for_deception(level, seed_canary_keys)` produces 72 entries in `full` and 56 in `restricted`. `CANARY_PATHS` = `/root/.aws/credentials`, `/root/prod_backup_credentials.txt`; deep decoys (full only) include `/root/.ssh/id_rsa`, `/tmp/.hidden_miner_config`. `/.env` is **not** in the VFS even though the session honeytoken detector checks it. The detector matches path or basename, so any mention of `id_rsa` or `.env` trips `honeytoken.access`. `build_default` probes `src/cowriex/cowriex-main/...` (stale dir name) and `/var/lib/cowriex/fs.pickle`, then falls back to the built-in tree. `honeyfs_seed.py` calls `generate_realistic_files()` (optional Faker) and is exposed via `cowrie-x seed-honeyfs`.
- **VFSAgent (`vfs_agent.py`):** the session tries the local command registry first (`CommandAdapter.run`), then `VFSAgent.run_command`. No API key, `provider: mock`, or `deception_mode: deterministic` returns deterministic mock output. Enforces `global_hourly_limit` (0 = unlimited) and `session_call_limit` (default 12); prompts pass through `redact_secrets` when `prompt_sanitization`; 60 s response cache (256 entries); 100-400 ms latency jitter; routes commands starting `./`, `/tmp/`, `/dev/shm/` or containing `| sh`, `| bash`, `sh -c`, `bash -c`, `wget `, `curl `, `chmod +x` to the sandbox only when `llm.enable_sandbox` is true (gVisor → Docker fallback; sandbox failure falls back to LLM/mock; otherwise LLM/mock directly).
- **SFTP:** uploads capped at 10 MB, saved as `<download_dir>/<sha256>`, read-only fake files (`/etc/hostname`, `/root/notes.txt`, `/root/.aws/credentials`). The bridge uses AsyncSSH internals (`SSHServerStreamSession(None, CowrieXSFTPServer, 3, False)` and `conn._owner`); retest on AsyncSSH upgrades.
- **Telnet/HTTP/DNS traps:** zero-dependency asyncio listeners, all default disabled (`protocols.telnet.port` 2323, `protocols.http.port` 8081, `protocols.dns.port` 5353, `dns.reply_ip` 10.0.0.4). Telnet sends a login/password prompt, accepts any credentials, then runs a line-based shell through the command registry/VFSAgent (same honeytoken checks; events carry `"protocol": "telnet"` and reuse `cowriex.session.*`/`login.*`/`command.*` IDs). HTTP serves fake `/.env`, `/wp-login.php`, `/admin`; DNS answers A queries with the configured IP. All feed `EventBus` and `RiskScorer`.

## 6. Config & Environment Reference

- **Sections:** `honeypot` (`listen_host`, `ssh_port`, `host_key_path`, `ssh_banner`, `hostname`, `os_version`, `prompt_user`, `prompt_path`, `auth_accept_after`, `banner_delay`, `max_connections`, `max_per_ip_per_minute`, `enable_tty_log`, `tty_log_dir`, `download_dir`, `enable_download_capture`); `deception` (`level`, `seed_canary_keys`, `hassh_action`, `hassh_threshold`); `fingerprinting` (`enable_hassh`, `geoip_db_path`); `llm` (`provider`, `model`, `endpoint`, `api_key`, `fallback_models`, `temperature`, `max_tokens`, `timeout_seconds`, `global_hourly_limit`, `session_call_limit`, `prompt_sanitization`, `deception_mode`, `enable_sandbox`, `response_policy_enabled`, `blocked_command_prefixes`, `llm_safe_fallback_enabled`, `max_output_chars`, `response_template_max_lines`); `anomaly` (`enabled`, `state_path`, `window_size`); `output` (`format`, `jsonl_enabled`, `jsonl_path`, `console_enabled`, `webhook_url`, `webhook_min_risk`, `syslog_host`, `syslog_port`); `protocols.http` (`enabled=false`, `listen_host`, `port=8081`); `protocols.dns` (`enabled=false`, `listen_host`, `port=5353`, `reply_ip=10.0.0.4`); `protocols.telnet` (`enabled=false`, `listen_host`, `port=2323`).
- **Env overrides:** `COWRIEX_LISTEN_HOST`, `COWRIEX_SSH_PORT`, `COWRIEX_SSH_BANNER`, `COWRIEX_HOSTNAME`, `COWRIEX_AUTH_ACCEPT_AFTER`, `COWRIEX_DECEPTION_LEVEL`, `COWRIEX_HASSH_ACTION`, `COWRIEX_GEOIP_DB`, `COWRIEX_JSONL_PATH`, `COWRIEX_OUTPUT_FORMAT`, `COWRIEX_WEBHOOK_URL`, `COWRIEX_SYSLOG_HOST`, `LLM_PROVIDER`, `LLM_MODEL`, `LLM_ENDPOINT`, `LLM_API_KEY`.
- **Read directly elsewhere:** `LLM_SESSION_ID` (OpenCode `x-opencode-session` header), `GEOIP_HTTP_FALLBACK` (default false; opt-in), `GEOIP_HTTP_CACHE_TTL_SECONDS` (86400), `COWRIEX_SANDBOX_RUNTIME` (gvisor), `COWRIEX_SANDBOX_MEMORY` (128m), `COWRIEX_SANDBOX_CPUS` (0.5), `COWRIEX_SANDBOX_TIMEOUT` (30.0).
- `load_settings` silently falls back to defaults when the YAML path does not exist. `configs/cowrie-x.yaml` and the `cowrie-x init-config` template are now in sync for all main keys; keep updating both when adding settings.

## 7. Fixed / Remaining Issues

Fixed in `6ac3988` (keep covered by tests): command registry execution via `CommandAdapter.run`, `detect_fuzz(raw_bytes, src_ip)`, `limiter.release_nowait`, and `hassh_action_applies(action, threshold, intel)` argument order.

Fixed in the uncommitted working tree on top of the v0.3.0 line (tests added; see §3):

- **GeoIP:** `geoip.enrich(ip, db_path="")` now accepts the configured `fingerprinting.geoip_db_path` (tried first, then fixed search paths), and the `ipwho.is` HTTP fallback is opt-in (`GEOIP_HTTP_FALLBACK` now defaults to false).
- **Synthetic HASSH:** new `hassh.is_synthetic_hassh(hash, algorithms)` filters fallback hashes by checking the algorithm string (`client:` / `unknown-kex`); `_capture_hassh` uses it and calls `hassh_dna.record_sighting(hash, src_ip)`.
- **Sandbox flag:** `llm.enable_sandbox` now gates both sandbox creation and complex-command routing (default false means complex commands go straight to LLM/mock).
- **Dead code removed:** `fingerprinting.enable_ja4s` and the unused `extract_ja4s` helper are gone.
- **Docs/config sync:** `cowrie-x init-config` template now includes download, `output.format`, and `protocols.*` keys; README no longer claims 8 canary honey-tokens.
- **CLI:** `cowrie-x seed-honeyfs` exports the generated VFS tree (wraps `honeyfs_seed.py`).
- **Telnet trap:** opt-in `protocols.telnet` (port 2323, disabled by default) with login prompt, registry/VFSAgent shell, honeytoken checks, and `protocol: "telnet"` events; wired into `run_forever` and tested end to end.
- **README accuracy:** added optional-traps table, updated architecture/comparison rows and CLI list, and replaced the stale sample JSONL (no more fake `should_alert`/`is_anomaly` keys) with a real event shape.
- **Tests/coverage:** 31 tests (up from 16), including live interactive shell, live HASSH drop mode, real LLM HTTP call + prompt redaction via a local fake server, webhook/syslog + Cowrie mapping, GeoIP mmdb branch (fake reader), Telnet login/commands/honeytoken, HTTP and Telnet traps through `run_forever`, and `seed-honeyfs`. `pytest-cov` added to dev extras; local coverage is **65%** and CI enforces `--cov-fail-under=60`.

Remaining open issues:

1. **Placeholders / author decision before publishing:** `README.md` has `<your-repo-url>`, `CONTRIBUTING.md` has `<your-username>`, and `pyproject.toml`/`LICENSE` carry `Radzi bin Zamri`.
2. **SFTP relies on AsyncSSH internals** (`SSHServerStreamSession(None, CowrieXSFTPServer, 3, False)`, `conn._owner`); keep the live SFTP test green on each Python/AsyncSSH matrix entry.
3. **Coverage / test gaps:** coverage is 65% against the 90% target (weakest: `commands/base.py` 37%, `sandbox.py` 34%, `fingerprint.py` 37%). No test uses a real MaxMind `.mmdb` (fake reader only), DNS trap is not exercised through `run_forever`, SFTP edge cases, sandbox backends, and Telnet rate-limit/timeout branches are untested. Raise the CI gate toward 90%.
4. **Release workflow untested:** `.github/workflows/release-docker.yml` expects a `v*` tag and GHCR permissions; nothing has run it yet, and the image contains base deps only (no `[llm]`/`[geoip]` extras).
5. **Local-only / legacy paths:** Docker is unavailable on this machine, so `Dockerfile`/`docker-compose.yml` are unverified. `vfs.build_default` still probes a stale `src/cowriex/cowriex-main/...` path and does not auto-load `seed-honeyfs` output; `honeyfs_seed.py`'s script default also writes inside the package dir (the CLI default is `var/lib/cowrie-x/honeyfs`).

## 8. Development & Verification Commands

```powershell
# Install editable with dev tools
pip install -e ".[dev]"

# Tests (needs PYTHONPATH unless installed editable)
$env:PYTHONPATH="src"; python -m pytest -q

# Tests with the CI coverage gate
$env:PYTHONPATH="src"; python -m pytest -q --cov=cowriex --cov-report=term-missing --cov-fail-under=60

# Lint / security (console scripts may not be on PATH; python -m works)
python -m ruff check src tests
python -m bandit -q -r src/cowriex -lll

# Run locally (default config path is relative to cwd)
cowrie-x run -c configs/cowrie-x.yaml
python -m cowriex.cli run -c configs/profiles/ubuntu-cloud.yaml

# CLI analytics
cowrie-x stats var/log/cowrie-x/events.jsonl
cowrie-x replay var/log/cowrie-x/tty/<id>/tty.log --timed
cowrie-x replay var/log/cowrie-x/tty/<id>/tty.log --asciinema out.cast
```

## 9. Remaining Roadmap (For Next Agents)

1. **Commit the §7 working-tree fixes** and raise the coverage gate toward `>= 90%` (currently 65% local, 60% CI gate).
2. **Release / SIEM polish:** validate `integrations/wazuh`, `integrations/elk`, `integrations/splunk` against real logs; test `.github/workflows/release-docker.yml` on a tag; verify the multi-arch image (base extras only today).
3. **Multi-protocol hardening:** rate limits/body caps/timeouts for HTTP and DNS traps, Telnet line-length caps and timeout tests, DNS trap integration test through `run_forever`; docs for `protocols.*` (README table exists).
4. **LLM provider hardening:** verify OpenAI-compatible, DeepSeek, Gemini, Groq/Anthropic via the `llm` extra, custom endpoints; keep it API-key only (no bundled local model runtime).
5. **Test expansion:** `commands/base.py` handlers, `fingerprint.py` fallback branches, `sandbox.py` backends, SFTP edge cases, real MaxMind `.mmdb` lookup, `hassh.py` drop thresholds.

## 10. Open-Source Release Checklist

- [ ] Decide on author name/handle in `pyproject.toml` and `LICENSE` (currently `Radzi bin Zamri`).
- [ ] Grep the tree (and `git log -p`) for forbidden strings: CloudSentinel, USAS, university/student IDs, personal emails, Azure/Vercel URLs, FYP, zis3c.dev.
- [ ] Confirm `.env`, keys, `var/`, host keys, captured payloads are untracked/ignored; drop the empty `.benchmarks/` dir or ignore it.
- [ ] Make README claims match code (canary counts, CLI commands, config keys, Python version, Docker extras, trap defaults) and validate the SIEM packs under `integrations/` against sample logs.
- [ ] Commit the working-tree fixes, run pytest with the coverage gate, ruff, and bandit, and build the Docker image in CI/locally.
- [ ] Add the GitHub remote, verify `.github/workflows/ci.yml` passes on Python 3.11/3.12/3.13, replace placeholder URLs/usernames, and only then test `.github/workflows/release-docker.yml` with a `v*` tag.

## 11. Notes for Next Agent

- `asyncssh.connect(...)` in tests must pass `config=None` and `gss_host=None` on Windows to avoid user-config/DNS permission issues; `start_server` also passes `gss_host=None` for offline startup.
- `HASSHDNA._KNOWN` has 33 entries. `MITRE_TECHNIQUES` has 22 definitions, but the 27 regex patterns only cover 19 (`T1078`, `T1083`, `T1110` have no pattern; `T1078`/`T1110` are scored from events).
- HASSH fallback surrogates are `client:`/`unknown-kex` algorithm strings; use `is_synthetic_hassh(hash, algos)` (never the MD5 hash alone) to detect them.
- TTY logs are written to `<tty_log_dir>/<session_id>/tty.log` and `tty.raw` with `[<epoch>.<ms>] IN:/OUT:` lines; `replay --timed/--asciinema` parses that format.
- The `cowrie-x` CLI defaults to `-c configs/cowrie-x.yaml` relative to cwd; a missing file silently loads defaults.
- `vfs.build_default` probes `src/cowriex/cowriex-main/...` (stale path) and `/var/lib/cowriex/fs.pickle`, then uses the built-in tree; `cowrie-x seed-honeyfs` output is not auto-loaded by the VFS yet.
- Keep `C:\Users\RADZ\project io\cowrie-x` its own clean Git repository; never copy FYP material or CloudSentinel code into it.
