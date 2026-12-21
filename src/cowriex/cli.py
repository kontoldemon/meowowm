"""Command-line interface for Cowrie-X."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
import time
from pathlib import Path

from . import __version__
from .analytics import export_asciinema_cast, format_stats_report, parse_tty_log, summarize_jsonl
from .config import load_settings
from .server import run_forever


DEFAULT_CONFIG_TEMPLATE = """# Cowrie-X Standalone SSH Honeypot Configuration
honeypot:
  listen_host: "0.0.0.0"
  ssh_port: 2222
  host_key_path: "var/lib/cowrie-x/ssh_host_ed25519_key"
  ssh_banner: "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
  hostname: "prod-node-01"
  os_version: "Ubuntu 24.04.1 LTS"
  auth_accept_after: 2
  banner_delay: 0.08
  max_connections: 200
  max_per_ip_per_minute: 30
  enable_tty_log: true
  tty_log_dir: "var/log/cowrie-x/tty"

deception:
  level: "full"          # "full" or "restricted"
  seed_canary_keys: true
  hassh_action: "monitor" # "monitor" or "drop"
  hassh_threshold: 80

fingerprinting:
  enable_hassh: true
  geoip_db_path: ""       # Optional path to MaxMind GeoLite2-City.mmdb

llm:
  provider: "openai"
  model: "openai/gpt-4o-mini"
  endpoint: ""            # Optional custom OpenAI-compatible or Ollama endpoint
  api_key: ""             # Leave blank for fast deterministic local shell
  timeout_seconds: 8.0
  global_hourly_limit: 60

anomaly:
  enabled: true
  state_path: "var/lib/cowrie-x/anomaly_model.json"
  window_size: 100

output:
  jsonl_enabled: true
  jsonl_path: "var/log/cowrie-x/events.jsonl"
  console_enabled: true
  webhook_url: ""         # Optional Slack/Discord/SIEM HTTP webhook
  webhook_min_risk: 70
  syslog_host: ""         # Optional UDP syslog forwarder
  syslog_port: 514
"""


def _cmd_run(args: argparse.Namespace) -> int:
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    settings = load_settings(args.config)
    if args.port:
        settings.honeypot.ssh_port = args.port
    if args.host:
        settings.honeypot.listen_host = args.host
    try:
        asyncio.run(run_forever(settings))
    except KeyboardInterrupt:
        print("\nCowrie-X stopped.")
    return 0


def _cmd_init_config(args: argparse.Namespace) -> int:
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists() and not args.force:
        print(f"Config already exists: {out} (use --force to overwrite)")
        return 1
    out.write_text(DEFAULT_CONFIG_TEMPLATE, encoding="utf-8", newline="\n")
    print(f"Wrote default config to {out}")
    return 0


def _cmd_replay(args: argparse.Namespace) -> int:
    tty_path = Path(args.file)
    if not tty_path.exists():
        print(f"TTY log not found: {tty_path}")
        return 1
    if args.asciinema:
        out = export_asciinema_cast(tty_path, args.asciinema)
        print(f"Exported asciinema v2 recording to {out}")
        return 0
    if args.timed:
        entries = parse_tty_log(tty_path)
        prev = 0.0
        speed = max(0.1, float(args.speed))
        for rel, text in entries:
            delay = min(2.0, max(0.0, (rel - prev) / speed))
            if delay > 0:
                time.sleep(delay)
            print(text, flush=True)
            prev = rel
        return 0
    print(tty_path.read_text(encoding="utf-8", errors="replace"))
    return 0


def _cmd_stats(args: argparse.Namespace) -> int:
    summary = summarize_jsonl(args.file, top_n=args.top)
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(format_stats_report(summary))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cowrie-x",
        description="Cowrie-X: Next-generation AsyncSSH honeypot with HASSH, MITRE ATT&CK, ML anomaly, and hybrid LLM VFS.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Start the Cowrie-X SSH honeypot")
    p_run.add_argument("-c", "--config", default="configs/cowrie-x.yaml", help="Path to YAML config file")
    p_run.add_argument("--host", default="", help="Override listen host")
    p_run.add_argument("--port", type=int, default=0, help="Override SSH port")
    p_run.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    p_run.set_defaults(func=_cmd_run)

    p_init = sub.add_parser("init-config", help="Generate a default cowrie-x.yaml config")
    p_init.add_argument("-o", "--output", default="configs/cowrie-x.yaml", help="Output path")
    p_init.add_argument("-f", "--force", action="store_true", help="Overwrite existing config")
    p_init.set_defaults(func=_cmd_init_config)

    p_rep = sub.add_parser("replay", help="Replay or export a recorded TTY session log")
    p_rep.add_argument("file", help="Path to TTY log file (e.g. var/log/cowrie-x/tty/<id>/tty.log)")
    p_rep.add_argument("--timed", action="store_true", help="Play back session with original timing")
    p_rep.add_argument("--speed", type=float, default=1.0, help="Playback speed multiplier for --timed")
    p_rep.add_argument("--asciinema", default="", help="Export session to asciinema v2 .cast file")
    p_rep.set_defaults(func=_cmd_replay)

    p_stats = sub.add_parser("stats", help="Summarize attacker telemetry from an events.jsonl log")
    p_stats.add_argument("file", nargs="?", default="var/log/cowrie-x/events.jsonl", help="Path to events.jsonl")
    p_stats.add_argument("--top", type=int, default=10, help="Number of top entries per category")
    p_stats.add_argument("--json", action="store_true", help="Output raw JSON summary")
    p_stats.set_defaults(func=_cmd_stats)

    p_ver = sub.add_parser("version", help="Print Cowrie-X version")
    p_ver.set_defaults(func=lambda _a: (print(f"cowrie-x {__version__}"), 0)[1])

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
