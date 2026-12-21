# Changelog

## v0.4.0 — 2026-12-21

- Added SCP upload quarantine and `cowrie-x watch` live event tail.
- Added an opt-in Telnet trap with the registry/VFS shell; HTTP and DNS traps gained per-IP rate limits, User-Agent/body capture and qtype logging.
- Added keyboard-interactive SSH auth, public-key SHA-256 capture and a `method` field on all login events.
- Enforced strict pytest settings (warnings-as-errors, strict markers/config, `xfail_strict`, 20 s timeout) with a 78% coverage gate in CI; 53 tests on Python 3.11 to 3.13.
- Improved shell realism (`head`/`tail`/`wc` file arguments, 189 registered command aliases) and serialized JSONL writes.
- Added the branded static website with pipeline overview, comparison, benchmark bars, quick start, FAQ, JSONL/CLI samples and a fullscreen demo lightbox.

Earlier versions: v0.1.0 to v0.3.0 established the AsyncSSH sensor, HASSH/MITRE/IsolationForest pipeline, SFTP upload quarantine, opt-in HTTP/DNS traps, persona profiles and SIEM packs.
