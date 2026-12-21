# Configuration Reference

Cowrie-X loads configuration from a YAML file (default `configs/cowrie-x.yaml`) and applies environment variable overrides on top.

Generate a fresh template anytime:

```bash
cowrie-x init-config -o configs/my-sensor.yaml
```

## YAML Sections

### `honeypot`

| Key | Default | Description |
| --- | --- | --- |
| `listen_host` | `"0.0.0.0"` | Bind address for SSH/SFTP/SCP |
| `ssh_port` | `2222` | Listening TCP port |
| `host_key_path` | `"var/lib/cowrie-x/ssh_host_ed25519_key"` | Auto-generated Ed25519 host key |
| `ssh_banner` | `"OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"` | SSH server identification string |
| `hostname` | `"prod-node-01"` | Shell prompt & `hostname` command value |
| `os_version` | `"Ubuntu 24.04.1 LTS"` | Login banner & `uname` persona |
| `auth_accept_after` | `2` | Rejects first `N-1` password attempts for realistic pacing |
| `banner_delay` | `0.08` | Interactive shell welcome delay in seconds |
| `max_connections` | `200` | Global concurrent connection cap |
| `max_per_ip_per_minute` | `30` | Sliding-window per-IP rate limit |
| `enable_tty_log` | `true` | Save per-session `tty.log` / `tty.raw` transcripts |
| `enable_download_capture` | `true` | Log `wget`/`curl` URLs and quarantine SFTP/SCP uploads |
| `download_dir` | `"var/lib/cowrie-x/downloads"` | SHA256 quarantine directory (never executable) |

### `deception` & `fingerprinting`

| Key | Default | Description |
| --- | --- | --- |
| `deception.level` | `"full"` | `"full"` (72 VFS entries + deep decoys) or `"restricted"` (56 entries) |
| `deception.seed_canary_keys` | `true` | Seed `.aws/credentials` and `prod_backup_credentials.txt` |
| `deception.hassh_action` | `"monitor"` | `"monitor"` (log only) or `"drop"` (disconnect malicious HASSH) |
| `deception.hassh_threshold` | `80` | Minimum HASSH threat score required to trigger `"drop"` |
| `fingerprinting.enable_hassh` | `true` | Extract 32-char MD5 HASSH from `SSH_MSG_KEXINIT` |
| `fingerprinting.geoip_db_path` | `""` | Optional local MaxMind `.mmdb` database path |

### `llm` (Optional API-Key Fallback)

Leave `api_key` blank to run 100% locally with zero API calls.

| Key | Default | Description |
| --- | --- | --- |
| `provider` | `"openai"` | Any LiteLLM provider (`openai`, `deepseek`, `gemini`, `groq`, `anthropic`) |
| `model` | `"openai/gpt-4o-mini"` | Model identifier |
| `endpoint` | `""` | Optional custom OpenAI-compatible base URL |
| `api_key` | `""` | Provider API key (prefer `LLM_API_KEY` env var) |
| `timeout_seconds` | `8.0` | Hard per-call timeout before falling back to local mock |
| `global_hourly_limit` | `60` | Global LLM call cap per hour (`0` = unlimited) |
| `session_call_limit` | `12` | Max LLM calls per attacker session |
| `prompt_sanitization` | `true` | Redact secrets/tokens before sending prompts |

### `output` & `protocols`

| Key | Default | Description |
| --- | --- | --- |
| `output.format` | `"cowriex"` | `"cowriex"` or `"cowrie"` (drop-in SIEM compatibility) |
| `output.jsonl_enabled` | `true` | Append structured JSONL events to disk |
| `output.jsonl_path` | `"var/log/cowrie-x/events.jsonl"` | Output JSONL log path |
| `output.jsonl_max_bytes` | `50000000` | Rotate JSONL before a write would exceed this size (0 disables rotation) |
| `output.jsonl_backup_count` | `3` | Number of rotated backups kept as `events.jsonl.1` ... `.N` (0 keeps no backups) |
| `output.webhook_url` | `""` | Optional Slack/Discord/SOAR webhook for high-risk events |
| `output.webhook_min_risk` | `70` | Minimum risk score (0-100) to dispatch webhook |
| `output.syslog_host` | `""` | Optional UDP syslog forwarder host |
| `protocols.http.enabled` | `false` | Opt-in HTTP trap (`/.env`, `/wp-login.php`, `/admin` on `8081/tcp`) |
| `protocols.dns.enabled` | `false` | Opt-in UDP DNS trap (`5353/udp`, replies `10.0.0.4`) |
| `protocols.telnet.enabled` | `false` | Opt-in Telnet trap (`2323/tcp`) |

## Environment Variable Overrides

| Variable | Overrides |
| --- | --- |
| `COWRIEX_LISTEN_HOST` | `honeypot.listen_host` |
| `COWRIEX_SSH_PORT` | `honeypot.ssh_port` |
| `COWRIEX_SSH_BANNER` | `honeypot.ssh_banner` |
| `COWRIEX_HOSTNAME` | `honeypot.hostname` |
| `COWRIEX_AUTH_ACCEPT_AFTER` | `honeypot.auth_accept_after` |
| `COWRIEX_DECEPTION_LEVEL` | `deception.level` |
| `COWRIEX_HASSH_ACTION` | `deception.hassh_action` |
| `COWRIEX_GEOIP_DB` | `fingerprinting.geoip_db_path` |
| `COWRIEX_JSONL_PATH` | `output.jsonl_path` |
| `COWRIEX_OUTPUT_FORMAT` | `output.format` |
| `COWRIEX_WEBHOOK_URL` | `output.webhook_url` |
| `COWRIEX_SYSLOG_HOST` | `output.syslog_host` |
| `LLM_PROVIDER`, `LLM_MODEL`, `LLM_ENDPOINT`, `LLM_API_KEY` | `llm.*` |
