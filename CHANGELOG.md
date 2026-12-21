# Changelog

## v0.5.1 - 2026-12-21

- Reached 100% statement coverage (115 tests) with sensor edge tests for fingerprint/HASSH fallbacks, host-key creation/loading, SFTP upload quarantine and virtual file branches, SSH session input handling, SSH server auth/GeoIP error paths, and HTTP/Telnet error branches. CI coverage gate is now 95%.
- Refactored the HTTP trap request handler into a testable module-level `_handle_client` function.
- Fixed SFTP `realpath("")` returning `/root/` instead of `/root`.

## v0.5.0 - 2026-12-21

- Added JSONL log rotation with `output.jsonl_max_bytes` (default 50 MB) and `output.jsonl_backup_count` (default 3); rotation is serialized with the existing write lock and keeps backups as `events.jsonl.1` ... `.N`.
- Raised test coverage from 81% to 96% (103 tests) with real MaxMind `.mmdb` fixture lookups, VFS agent budget/cache/provider paths, sandbox Docker/gVisor/SDK success, timeout and error branches, full Telnet session/rate-limit/error flows, HTTP/DNS trap edge cases, CLI watch/replay/stats paths, and command handler coverage. CI coverage gate is now 90%.
- Fixed secret redaction for `-p <value>` flags when a space separates the flag and value.
- Fixed stale `cowriex-main` VFS search paths to `/var/lib/cowrie-x/fs.pickle` and `/var/lib/cowrie-x/honeyfs` (plus the package `honeyfs` directory).
- Packaging: renamed author credit to "Cowrie-X contributors", added PyPI project URLs and classifiers, included `geoip2` in the dev extra for the real `.mmdb` test fixture, and added a manual PyPI trusted-publishing workflow (`.github/workflows/publish.yml`).

## v0.4.0 — 2026-12-21

- Added SCP upload quarantine and `cowrie-x watch` live event tail.
- Added an opt-in Telnet trap with the registry/VFS shell; HTTP and DNS traps gained per-IP rate limits, User-Agent/body capture and qtype logging.
- Added keyboard-interactive SSH auth, public-key SHA-256 capture and a `method` field on all login events.
- Enforced strict pytest settings (warnings-as-errors, strict markers/config, `xfail_strict`, 20 s timeout) with a 78% coverage gate in CI; 53 tests on Python 3.11 to 3.13.
- Improved shell realism (`head`/`tail`/`wc` file arguments, 189 registered command aliases) and serialized JSONL writes.
- Added the branded static website with pipeline overview, comparison, benchmark bars, quick start, FAQ, JSONL/CLI samples and a fullscreen demo lightbox.

Earlier versions: v0.1.0 to v0.3.0 established the AsyncSSH sensor, HASSH/MITRE/IsolationForest pipeline, SFTP upload quarantine, opt-in HTTP/DNS traps, persona profiles and SIEM packs.
