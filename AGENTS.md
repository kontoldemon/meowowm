# Cowrie-X — Agent Context & Development Handoff

Last updated: 2026-12-21. Snapshot verified against commit `d77c1b8` (v0.2.0) with a fast-moving working tree (uncommitted v0.3.0 work was present at write time). Read this first, then run `git log --oneline -5` and `git status --short` before trusting any status claim below.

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
- **No unsolicited third-party egress:** Geolocation lookups must be opt-in. `geoip.py` currently falls back to `https://ipwho.is/<ip>` with `GEOIP_HTTP_FALLBACK=true` by default; treat that as a bug to make opt-in (see §7).
- **Independent open-source attribution:** Keep the README notice stating Cowrie-X is an independent clean-room Python honeypot inspired by Cowrie and not affiliated with the upstream Cowrie project.
- **Never commit secrets or runtime data:** `.env`, API keys, `var/`, generated SSH host keys, captured payloads, `__pycache__/`, `.pytest_cache/`, `.ruff_cache/`. `.gitignore` covers these; delete or ignore the empty `.benchmarks/` directory if benchmark tooling is added.

## 3. Verified Status (snapshot)

- **Git:** repo initialized, branch `main`, commits `e209cfd` (v0.1.0) and `d77c1b8` (v0.2.0). **No remote configured yet; CI has never run.** At write time the working tree had uncommitted v0.3.0 work: `pyproject.toml`/`__init__.py` bumped to 0.3.0, README updates, `integrations/elk/`, `integrations/splunk/`, `assets/`, `.github/workflows/release-docker.yml`, and `tests/test_cowriex_modules.py`.
- **Local environment:** Windows, Python 3.13.0. `python -m ruff check src tests` passes (the `ruff` console script is not on PATH; use `python -m ruff`). `bandit` is installed (`python -m bandit`). No Docker CLI locally, so `Dockerfile` and `docker-compose.yml` are unverified here.
- **Tests:** 9 tests in `tests/test_cowriex_core.py`, **9 passed** locally (`$env:PYTHONPATH="src"; python -m pytest -q`, ~15 s). Coverage is not configured or measured yet. No tests for interactive shell input, HASSH drop mode, limiter release, GeoIP, LLM calls, or most command handlers.
- **Works today:** server startup/host-key generation, password auth pacing, exec-mode E2E smoke (served through `VFSAgent` because of §7 #1), SFTP upload quarantine, HTTP/DNS traps (tested directly, not through `run_forever`), JSONL/console/syslog/webhook output, Cowrie-compat event mapping, `stats` / `replay --timed` / `--asciinema`, persona profiles, risk scorer, anomaly persistence, MITRE/HASSH lookup tables.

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
│   └── release-docker.yml      # WIP: multi-arch image release
├── configs/
│   ├── cowrie-x.yaml           # Default config (SSH :2222, JSONL + TTY, traps disabled)
│   └── profiles/               # ubuntu-cloud.yaml, alpine-container.yaml, iot-router.yaml
├── integrations/
│   ├── wazuh/                  # cowriex_rules.xml + README
│   └── elk/, splunk/           # WIP SIEM packs
├── assets/                     # WIP (present at snapshot)
├── src/cowriex/
│   ├── __init__.py             # __version__
│   ├── config.py               # Pydantic settings: honeypot, deception, fingerprinting, llm, anomaly, output, protocols + env overrides
│   ├── server.py               # start_server() / run_forever(); Ed25519 host key; opt-in HTTP/DNS traps
│   ├── cli.py                  # run, init-config, replay (--timed/--speed/--asciinema), stats, version
│   ├── analytics.py            # summarize_jsonl, format_stats_report, parse_tty_log, export_asciinema_cast
│   ├── outputs.py              # EventBus: JSONL, console, UDP syslog, webhook; format cowriex|cowrie
│   ├── scoring.py              # Evidence-based risk scorer (0-100)
│   ├── hassh.py                # 33-signature HASSHDNA, lookup, record_sighting (unused), hassh_action_applies
│   ├── mitre.py                # 61-entry HOMOGLYPH_MAP, 27 regex patterns, 22 technique definitions
│   ├── anomaly.py              # 16-feature IsolationForest detector + JSON state (counters only)
│   ├── geoip.py                # Optional geoip2 mmdb lookup + ipwho.is HTTP fallback + static fallback
│   ├── vfs.py                  # In-memory Linux VFS; CANARY_PATHS has 2 entries; deep decoys in full mode
│   ├── vfs_agent.py            # VFSAgent: openai-compatible/gemini/litellm, redaction, budgets, deterministic mock, sandbox routing
│   ├── sandbox.py              # Docker / gVisor / DockerSDK / Firecracker stub; env-configured
│   ├── honeyfs_seed.py         # Standalone VFS export script (not wired to CLI)
│   ├── commands/
│   │   ├── base.py             # 189 registry keys (94 unique bare commands); docstring says "55+" (stale)
│   │   └── __init__.py         # Command base class + CommandAdapter (has start/call/flush, NO run())
│   ├── protocols/              # http_trap.py, dns_trap.py (both disabled by default)
│   └── sensor/
│       ├── ssh.py              # CowrieXSSHServer: auth pacing, HASSH capture/drop, event enrichment
│       ├── session.py          # CowrieXSession: banner, exec, interactive shell, SFTP bridge, download URL events
│       ├── sftp.py             # CowrieXSFTPServer: fake read-only files + SHA256 quarantine of uploads
│       ├── fingerprint.py      # HASSH extraction from AsyncSSH _client_kexinit; extract_ja4s (unused)
│       ├── downloads.py        # extract_download_urls, detect_download_tool, save_captured_payload
│       ├── limits.py           # ConnectionLimiter: per-IP (30/min) + global cap (max_connections)
│       └── tty.py              # TTYLogger (tty.log/tty.raw, 1 MB cap) + detect_fuzz(data, src_ip)
└── tests/
    └── test_cowriex_core.py    # 9 tests; WIP module tests untracked at snapshot
```

## 5. Runtime Contracts Worth Knowing

- **Events** use `cowriex.*` IDs; `output.format: cowrie` maps them to `cowrie.*` and adds a `sensor` hostname field. Emitted IDs: `session.connect`, `session.closed`, `login.failed`, `login.success` (**plaintext passwords by design; keep logs private**), `client.kex`, `hassh.drop`, `command.input` (may carry `anomaly`), `command.output`, `honeytoken.access`, `session.file_download` (URL + tool only; never fetched), `session.file_upload` (SFTP SHA256 quarantine), `session.fuzz`, `http.request`.
- **Common event fields:** `eventid`, `session`, `src_ip`, `src_port`, `username`, `hassh`, `client_version`, `risk_score`, `mitre_techniques`, `new_techniques`, `high_risk`, plus `geo` when GeoIP works.
- **Risk scorer (`scoring.py`):** weights 5-30 per technique, each technique counted once per session. `login.failed` adds `T1110`; `login.success` adds `T1021.004` + `T1078`; `honeytoken.access` adds `T1555`. Failed logins >= 5 floor `min(60, 20 + 4n)`; honeytoken floor 75; HASSH high/critical gives +20 once; a single low-stage event caps at 40 unless critical/honeytoken/bruteforce; critical set `{T1098, T1486, T1003, T1496, T1505.003}` forces `high_risk`; alert threshold 70; max 100.
- **Anomaly (`anomaly.py`):** 16 command features; IsolationForest (100 estimators, contamination 0.1, random_state 42); trains at >= 10 commands, retrains every 50; saves counters/feature names every 10 commands; loads counters on start but retrains the model; anomaly score is analysis-only and never drives scoring or blocking.
- **VFS (`vfs.py`):** `for_deception(level, seed_canary_keys)` produces 72 entries in `full` and 56 in `restricted`. `CANARY_PATHS` = `/root/.aws/credentials`, `/root/prod_backup_credentials.txt`; deep decoys (full only) include `/root/.ssh/id_rsa`, `/tmp/.hidden_miner_config`. `/.env` is **not** in the VFS even though the session honeytoken detector checks it. The detector matches path or basename, so any mention of `id_rsa` or `.env` trips `honeytoken.access`. `build_default` probes `src/cowriex/cowriex-main/...` (stale dir name) and `/var/lib/cowriex/fs.pickle`, then falls back to the built-in tree. `honeyfs_seed.py` calls `generate_realistic_files()` (optional Faker) but is not exposed via CLI.
- **VFSAgent (`vfs_agent.py`):** should try the local registry first, then VFSAgent; today the registry always falls through (§7 #1). No API key, `provider: mock`, or `deception_mode: deterministic` returns deterministic mock output. Enforces `global_hourly_limit` (0 = unlimited) and `session_call_limit` (default 12); prompts pass through `redact_secrets` when `prompt_sanitization`; 60 s response cache (256 entries); 100-400 ms latency jitter; routes commands starting `./`, `/tmp/`, `/dev/shm/` or containing `| sh`, `| bash`, `sh -c`, `bash -c`, `wget `, `curl `, `chmod +x` to the sandbox (gVisor → Docker fallback; sandbox failure falls back to LLM/mock).
- **SFTP:** uploads capped at 10 MB, saved as `<download_dir>/<sha256>`, read-only fake files (`/etc/hostname`, `/root/notes.txt`, `/root/.aws/credentials`). The bridge uses AsyncSSH internals (`SSHServerStreamSession(None, CowrieXSFTPServer, 3, False)` and `conn._owner`); retest on AsyncSSH upgrades.
- **HTTP/DNS traps:** zero-dependency asyncio listeners; default disabled (`protocols.http.port` 8081, `protocols.dns.port` 5353, `reply_ip` 10.0.0.4). HTTP serves fake `/.env`, `/wp-login.php`, `/admin`; DNS replies with the configured IP. Both feed `EventBus` and `RiskScorer`.

## 6. Config & Environment Reference

- **Sections:** `honeypot` (`listen_host`, `ssh_port`, `host_key_path`, `ssh_banner`, `hostname`, `os_version`, `prompt_user`, `prompt_path`, `auth_accept_after`, `banner_delay`, `max_connections`, `max_per_ip_per_minute`, `enable_tty_log`, `tty_log_dir`, `download_dir`, `enable_download_capture`); `deception` (`level`, `seed_canary_keys`, `hassh_action`, `hassh_threshold`); `fingerprinting` (`enable_hassh`, `enable_ja4s` [dead], `geoip_db_path`); `llm` (`provider`, `model`, `endpoint`, `api_key`, `fallback_models`, `temperature`, `max_tokens`, `timeout_seconds`, `global_hourly_limit`, `session_call_limit`, `prompt_sanitization`, `deception_mode`, `enable_sandbox` [dead], `response_policy_enabled`, `blocked_command_prefixes`, `llm_safe_fallback_enabled`, `max_output_chars`, `response_template_max_lines`); `anomaly` (`enabled`, `state_path`, `window_size`); `output` (`format`, `jsonl_enabled`, `jsonl_path`, `console_enabled`, `webhook_url`, `webhook_min_risk`, `syslog_host`, `syslog_port`); `protocols.http` (`enabled=false`, `listen_host`, `port=8081`); `protocols.dns` (`enabled=false`, `listen_host`, `port=5353`, `reply_ip=10.0.0.4`).
- **Env overrides:** `COWRIEX_LISTEN_HOST`, `COWRIEX_SSH_PORT`, `COWRIEX_SSH_BANNER`, `COWRIEX_HOSTNAME`, `COWRIEX_AUTH_ACCEPT_AFTER`, `COWRIEX_DECEPTION_LEVEL`, `COWRIEX_HASSH_ACTION`, `COWRIEX_GEOIP_DB`, `COWRIEX_JSONL_PATH`, `COWRIEX_OUTPUT_FORMAT`, `COWRIEX_WEBHOOK_URL`, `COWRIEX_SYSLOG_HOST`, `LLM_PROVIDER`, `LLM_MODEL`, `LLM_ENDPOINT`, `LLM_API_KEY`.
- **Read directly elsewhere:** `LLM_SESSION_ID` (OpenCode `x-opencode-session` header), `GEOIP_HTTP_FALLBACK` (default true), `GEOIP_HTTP_CACHE_TTL_SECONDS` (86400), `COWRIEX_SANDBOX_RUNTIME` (gvisor), `COWRIEX_SANDBOX_MEMORY` (128m), `COWRIEX_SANDBOX_CPUS` (0.5), `COWRIEX_SANDBOX_TIMEOUT` (30.0).
- `load_settings` silently falls back to defaults when the YAML path does not exist. `configs/cowrie-x.yaml` and the `cowrie-x init-config` template are missing some newer keys (`output.format`, download fields, traps, optional LLM fields); update both when adding settings.

## 7. Known Broken Wiring — Fix These First (verified at `d77c1b8`)

1. **Command registry is unreachable.** `CowrieXSession._try_local_command` (`sensor/session.py`) calls `adapter.run(cmd)`, but `CommandAdapter` (`commands/__init__.py`) has no `run`; the `AttributeError` is swallowed and returns `None`, so every command falls through to `VFSAgent.run_command`. The E2E test passes because the deterministic mock returns `uid=0(root)` for `id`. Fix: instantiate `handler_cls(adapter, *args)`, call `start()`, return `adapter.flush()`; add a test asserting real registry output differs from the mock.
2. **Interactive shell crashes on the first keystroke.** `CowrieXSession.data_received` calls `detect_fuzz(text)` but `sensor/tty.detect_fuzz(data: bytes, src_ip: str)` requires two arguments and bytes checks (`len(data) > 65536`, `b"\x00"*100 in data`). Pass bytes + `self.server.src_ip` (and handle fuzz before line editing); add a live interactive-shell test.
3. **Connection limiter leaks the global counter.** `CowrieXSSHServer.connection_lost` calls `self.limiter.release(...)`, but `ConnectionLimiter` only defines `release_nowait`. The `AttributeError` leaves `_total` undiminished, so after `max_connections` (200) cumulative accepted connections the server rejects every new connection until restart. Fix the call; test acquire/release.
4. **HASSH drop mode raises.** `begin_auth` calls `hassh_action_applies(intel, threshold)` but the signature is `(action, threshold, intel)`. `monitor` masks it; `drop` raises when a HASSH is set. Pass `self.settings.deception.hassh_action` as the first argument.
5. **GeoIP never enriches.** `emit_event` calls `geo_enrich(ip, geoip_db_path)` but `geoip.enrich(ip)` takes one argument; the `TypeError` is swallowed. `fingerprinting.geoip_db_path` is also never passed to `geoip.py` (it searches fixed paths), and the `https://ipwho.is/<ip>` HTTP fallback is on by default. Wire the path and make the HTTP fallback opt-in to honour §2.
6. **Synthetic HASSH fallbacks are recorded as real.** `_capture_hassh` filters on `hassh_hash.startswith("client:")` / `== "unknown-kex"`, but those markers live in the algorithm string (`algos`), not the MD5 `hassh_hash`. Check `algos` instead.
7. **Dead config / unused helpers:** `fingerprinting.enable_ja4s` (`extract_ja4s` never called), `llm.enable_sandbox` (sandbox is always created; routing ignores the flag), `hassh.record_sighting`/`get_stats` (never called), `honeyfs_seed.py` not wired to CLI. `enable_download_capture` currently gates SFTP upload quarantine and download-URL event emission only (no HTTP payload fetching, by design).
8. **Docs drift:** README still claims "8 canary honey-tokens" (actual: 2 `CANARY_PATHS` + deep decoys; `/.env` not in VFS); `CONTRIBUTING.md`/README use `<your-username>`/`<your-repo-url>` placeholders; Dockerfile installs base deps only (no `llm`/`geoip` extras). Verify README stats and commands after each feature batch.
9. **SFTP uses AsyncSSH private APIs** (`_owner`, `SSHServerStreamSession`). Keep the live SFTP test green on every Python/AsyncSSH matrix entry.
10. **No regression tests for the bugs above** — add them as you fix (registry output, interactive shell, limiter release, drop mode, GeoIP arity, synthetic HASSH filtering, HTTP/DNS traps via `run_forever`).

## 8. Development & Verification Commands

```powershell
# Install editable with dev tools
pip install -e ".[dev]"

# Tests (needs PYTHONPATH unless installed editable)
$env:PYTHONPATH="src"; python -m pytest -q

# Lint / security (console scripts may not be on PATH; python -m works)
python -m ruff check src tests
python -m bandit -q -r src/cowriex -ll

# Run locally (default config path is relative to cwd)
cowrie-x run -c configs/cowrie-x.yaml
python -m cowriex.cli run -c configs/profiles/ubuntu-cloud.yaml

# CLI analytics
cowrie-x stats var/log/cowrie-x/events.jsonl
cowrie-x replay var/log/cowrie-x/tty/<id>/tty.log --timed
cowrie-x replay var/log/cowrie-x/tty/<id>/tty.log --asciinema out.cast
```

## 9. Remaining Roadmap (For Next Agents)

1. **Fix §7 wiring bugs first** and add the missing regression tests; then add coverage measurement and a `>= 90%` gate to CI (no coverage tool/config today).
2. **Finish SIEM / release polish:** `integrations/elk/`, `integrations/splunk/` (WIP), `.github/workflows/release-docker.yml` (WIP), multi-arch image publishing, Wazuh rules validation.
3. **Multi-protocol hardening:** rate limits / body caps / timeouts for HTTP and DNS traps, `run_forever` integration tests, docs for `protocols.*`.
4. **LLM provider hardening:** verify OpenAI-compatible, DeepSeek, Gemini, Groq/Anthropic via the `llm` extra, custom endpoints; keep it API-key only (no bundled local model runtime).
5. **Test expansion:** `commands/` handlers, `vfs.py`, `vfs_agent.py` policy/budgets/redaction, `hassh.py` drop logic, `outputs.py` webhook/syslog, interactive shell, SFTP edge cases.

## 10. Open-Source Release Checklist

- [ ] Decide on author name/handle in `pyproject.toml` and `LICENSE` (currently `Radzi bin Zamri`).
- [ ] Grep the tree (and `git log -p`) for forbidden strings: CloudSentinel, USAS, university/student IDs, personal emails, Azure/Vercel URLs, FYP, zis3c.dev.
- [ ] Confirm `.env`, keys, `var/`, host keys, captured payloads are untracked/ignored; drop the empty `.benchmarks/` dir or ignore it.
- [ ] Make README claims match code (canary counts, CLI commands, config keys, Python version, Docker extras, trap defaults).
- [ ] Fix §7; run pytest, ruff, bandit, and build the Docker image in CI/locally.
- [ ] Add the GitHub remote, verify `.github/workflows/ci.yml` passes on Python 3.11/3.12/3.13, replace placeholder URLs/usernames, and decide the first tagged release.

## 11. Notes for Next Agent

- `asyncssh.connect(...)` in tests must pass `config=None` and `gss_host=None` on Windows to avoid user-config/DNS permission issues; `start_server` also passes `gss_host=None` for offline startup.
- `HASSHDNA._KNOWN` has 33 entries. `MITRE_TECHNIQUES` has 22 definitions, but the 27 regex patterns only cover 19 (`T1078`, `T1083`, `T1110` have no pattern; `T1078`/`T1110` are scored from events).
- TTY logs are written to `<tty_log_dir>/<session_id>/tty.log` and `tty.raw` with `[<epoch>.<ms>] IN:/OUT:` lines; `replay --timed/--asciinema` parses that format.
- The `cowrie-x` CLI defaults to `-c configs/cowrie-x.yaml` relative to cwd; a missing file silently loads defaults.
- Keep `C:\Users\RADZ\project io\cowrie-x` its own clean Git repository; never copy FYP material or CloudSentinel code into it.
