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
from .analytics import (
    export_asciinema_cast,
    format_live_event_line,
    format_stats_report,
    parse_tty_log,
    summarize_jsonl,
)
from .config import load_settings
from .honeyfs_seed import seed_honeyfs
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
  enable_download_capture: true
  download_dir: "var/lib/cowrie-x/downloads"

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
  endpoint: ""            # Optional custom OpenAI-compatible API endpoint
  api_key: ""             # Leave blank for fast deterministic local shell
  timeout_seconds: 8.0
  global_hourly_limit: 60

anomaly:
  enabled: true
  state_path: "var/lib/cowrie-x/anomaly_model.json"
  window_size: 100

output:
  format: "cowriex"       # "cowriex" or "cowrie" (SIEM-compatible event IDs)
  jsonl_enabled: true
  jsonl_path: "var/log/cowrie-x/events.jsonl"
  jsonl_max_bytes: 50000000   # rotate above this size (0 disables)
  jsonl_backup_count: 3
  console_enabled: true
  webhook_url: ""         # Optional Slack/Discord/SIEM HTTP webhook
  webhook_min_risk: 70
  syslog_host: ""         # Optional UDP syslog forwarder
  syslog_port: 514

protocols:
  http:
    enabled: false
    listen_host: "0.0.0.0"
    port: 8081
  dns:
    enabled: false
    listen_host: "0.0.0.0"
    port: 5353
    reply_ip: "10.0.0.4"
  telnet:
    enabled: false
    listen_host: "0.0.0.0"
    port: 2323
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


def _cmd_watch(args: argparse.Namespace) -> int:
    path = Path(args.file)
    if not path.exists():
        print(f"Event log not found: {path}")
        return 1
    use_color = not args.no_color
    min_risk = int(args.min_risk)

    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    for raw in lines[-max(1, int(args.tail)) :]:
        if not raw.strip():
            continue
        try:
            ev = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if int(ev.get("risk_score") or 0) >= min_risk:
            print(format_live_event_line(ev, use_color=use_color), flush=True)

    if args.once:
        return 0

    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            fh.seek(0, 2)
            while True:
                line = fh.readline()
                if not line:
                    time.sleep(0.25)
                    continue
                if not line.strip():
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if int(ev.get("risk_score") or 0) >= min_risk:
                    print(format_live_event_line(ev, use_color=use_color), flush=True)
    except KeyboardInterrupt:
        return 0


def _cmd_seed_honeyfs(args: argparse.Namespace) -> int:
    return 0 if seed_honeyfs(Path(args.output), args.profile) > 0 else 1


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

    p_watch = sub.add_parser("watch", help="Live-tail events.jsonl with colored threat telemetry")
    p_watch.add_argument("file", nargs="?", default="var/log/cowrie-x/events.jsonl", help="Path to events.jsonl")
    p_watch.add_argument("--tail", type=int, default=20, help="Show last N events on startup")
    p_watch.add_argument("--min-risk", type=int, default=0, help="Only show events with risk_score >= N")
    p_watch.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    p_watch.add_argument("--once", action="store_true", help="Print recent events and exit without following")
    p_watch.set_defaults(func=_cmd_watch)

    p_seed = sub.add_parser("seed-honeyfs", help="Export the generated deceptive VFS tree to a directory")
    p_seed.add_argument("-o", "--output", default="var/lib/cowrie-x/honeyfs", help="Output directory")
    p_seed.add_argument(
        "--profile",
        default="ubuntu-22.04",
        choices=["ubuntu-22.04", "alpine-3.18"],
        help="OS profile for the VFS tree",
    )
    p_seed.set_defaults(func=_cmd_seed_honeyfs)

    p_ver = sub.add_parser("version", help="Print Cowrie-X version")
    p_ver.set_defaults(func=lambda _a: (print(f"cowrie-x {__version__}"), 0)[1])

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
