"""Zero-dependency CLI analytics and asciinema TTY exporter for Cowrie-X."""

from __future__ import annotations

import json
import re
import time
from collections import Counter
from pathlib import Path
from typing import Any

_TTY_LINE_RE = re.compile(r"^\[(\d+(?:\.\d+)?)\]\s?(.*)$")


def summarize_jsonl(jsonl_path: str | Path, top_n: int = 10) -> dict[str, Any]:
    """Compute summary statistics from a Cowrie-X or Cowrie-compat JSONL event log."""
    path = Path(jsonl_path)
    total_events = 0
    sessions: set[str] = set()
    ips: Counter[str] = Counter()
    event_ids: Counter[str] = Counter()
    usernames: Counter[str] = Counter()
    passwords: Counter[str] = Counter()
    hassh_hashes: Counter[str] = Counter()
    mitre_ttps: Counter[str] = Counter()
    commands: Counter[str] = Counter()
    download_urls: Counter[str] = Counter()
    high_risk_sessions: set[str] = set()
    max_risk = 0

    if not path.exists():
        return {
            "path": str(path),
            "total_events": 0,
            "unique_ips": 0,
            "unique_sessions": 0,
            "high_risk_sessions": 0,
            "max_risk_score": 0,
            "event_counts": [],
            "top_ips": [],
            "top_usernames": [],
            "top_passwords": [],
            "top_hassh": [],
            "top_mitre": [],
            "top_commands": [],
            "top_urls": [],
        }

    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue

            total_events += 1
            ev_id = str(ev.get("eventid") or "unknown")
            event_ids[ev_id] += 1

            sess = str(ev.get("session") or "")
            if sess:
                sessions.add(sess)

            ip = str(ev.get("src_ip") or "")
            if ip:
                ips[ip] += 1

            if ev_id.endswith(("login.failed", "login.success")):
                user = str(ev.get("username") or "")
                pwd = str(ev.get("password") or "")
                if user:
                    usernames[user] += 1
                if pwd:
                    passwords[pwd] += 1

            hassh = str(ev.get("hassh") or "")
            if hassh:
                hassh_hashes[hassh] += 1

            cmd = str(ev.get("input") or "").strip()
            if cmd and ev_id.endswith("command.input"):
                commands[cmd] += 1

            url = str(ev.get("url") or "").strip()
            if url:
                download_urls[url] += 1

            for ttp in ev.get("mitre_techniques") or []:
                if ttp:
                    mitre_ttps[str(ttp)] += 1

            risk = int(ev.get("risk_score") or 0)
            if risk > max_risk:
                max_risk = risk
            if risk >= 70 and sess:
                high_risk_sessions.add(sess)

    return {
        "path": str(path),
        "total_events": total_events,
        "unique_ips": len(ips),
        "unique_sessions": len(sessions),
        "high_risk_sessions": len(high_risk_sessions),
        "max_risk_score": max_risk,
        "event_counts": event_ids.most_common(top_n),
        "top_ips": ips.most_common(top_n),
        "top_usernames": usernames.most_common(top_n),
        "top_passwords": passwords.most_common(top_n),
        "top_hassh": hassh_hashes.most_common(top_n),
        "top_mitre": mitre_ttps.most_common(top_n),
        "top_commands": commands.most_common(top_n),
        "top_urls": download_urls.most_common(top_n),
    }


def format_stats_report(summary: dict[str, Any]) -> str:
    """Format JSONL summary stats as a concise CLI table."""
    lines = [
        f"Cowrie-X Log Summary: {summary['path']}",
        "=" * 56,
        f"Total events       : {summary['total_events']}",
        f"Unique source IPs  : {summary['unique_ips']}",
        f"Unique sessions    : {summary['unique_sessions']}",
        f"High-risk sessions : {summary['high_risk_sessions']} (risk >= 70)",
        f"Max risk score     : {summary['max_risk_score']}/100",
    ]

    sections = [
        ("Event Breakdown", summary["event_counts"]),
        ("Top Source IPs", summary["top_ips"]),
        ("Top Usernames", summary["top_usernames"]),
        ("Top Passwords", summary["top_passwords"]),
        ("Top HASSH Fingerprints", summary["top_hassh"]),
        ("Top MITRE ATT&CK Techniques", summary["top_mitre"]),
        ("Top Attacker Commands", summary["top_commands"]),
        ("Captured Download URLs", summary["top_urls"]),
    ]
    for title, items in sections:
        if not items:
            continue
        lines.append("")
        lines.append(f"{title}:")
        for key, count in items:
            lines.append(f"  {count:>6}  {key}")
    return "\n".join(lines)


def parse_tty_log(tty_path: str | Path) -> list[tuple[float, str]]:
    """Parse timestamped Cowrie-X tty.log entries into (relative_seconds, text)."""
    path = Path(tty_path)
    entries: list[tuple[float, str]] = []
    first_ts: float | None = None
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = _TTY_LINE_RE.match(raw)
        if not m:
            continue
        ts = float(m.group(1))
        if first_ts is None:
            first_ts = ts
        rel = max(0.0, ts - first_ts)
        entries.append((rel, m.group(2)))
    return entries


def export_asciinema_cast(tty_path: str | Path, out_path: str | Path, width: int = 100, height: int = 30) -> Path:
    """Convert a Cowrie-X tty.log file into an asciinema v2 .cast recording."""
    entries = parse_tty_log(tty_path)
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    header = {
        "version": 2,
        "width": width,
        "height": height,
        "timestamp": int(time.time()),
        "title": f"Cowrie-X Session Replay ({Path(tty_path).parent.name})",
    }
    with out.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(header) + "\n")
        for rel, text in entries:
            kind = "i" if text.startswith("IN: ") else "o"
            body = text[4:] if text.startswith("IN: ") else (text[5:] if text.startswith("OUT: ") else text)
            fh.write(json.dumps([round(rel, 3), kind, body + "\r\n"]) + "\n")
    return out


_ANSI_RESET = "\033[0m"
_ANSI_CYAN = "\033[36m"
_ANSI_GREEN = "\033[32m"
_ANSI_YELLOW = "\033[33m"
_ANSI_MAGENTA = "\033[35m"
_ANSI_RED = "\033[31m"
_ANSI_DIM = "\033[2m"


def format_live_event_line(ev: dict[str, Any], use_color: bool = True) -> str:
    """Format a single JSONL event as a concise, optionally ANSI-colored terminal line."""
    ev_id = str(ev.get("eventid") or "event")
    src_ip = str(ev.get("src_ip") or "-")
    sess = str(ev.get("session") or "-")[:12]
    risk = int(ev.get("risk_score") or 0)
    ttps = ev.get("mitre_techniques") or []
    ttp_str = f" [{','.join(str(t) for t in ttps)}]" if ttps else ""
    detail = str(
        ev.get("input")
        or ev.get("filename")
        or ev.get("url")
        or ev.get("hassh")
        or ev.get("username")
        or ev.get("reason")
        or ""
    )

    if not use_color:
        return f"[{ev_id}] src={src_ip} session={sess} risk={risk}/100{ttp_str} {detail}".rstrip()

    if risk >= 70 or "honeytoken" in ev_id or "drop" in ev_id:
        tag_col = _ANSI_RED
    elif "file_download" in ev_id or "file_upload" in ev_id or "login.failed" in ev_id:
        tag_col = _ANSI_YELLOW
    elif "login.success" in ev_id:
        tag_col = _ANSI_GREEN
    elif "kex" in ev_id:
        tag_col = _ANSI_MAGENTA
    else:
        tag_col = _ANSI_CYAN

    risk_col = _ANSI_RED if risk >= 70 else (_ANSI_YELLOW if risk >= 30 else _ANSI_DIM)
    ttp_part = f" {_ANSI_MAGENTA}[{','.join(str(t) for t in ttps)}]{_ANSI_RESET}" if ttps else ""
    return (
        f"{tag_col}[{ev_id:<26}]{_ANSI_RESET} "
        f"{_ANSI_DIM}src={_ANSI_RESET}{src_ip} "
        f"{_ANSI_DIM}sess={_ANSI_RESET}{sess} "
        f"{risk_col}risk={risk}/100{_ANSI_RESET}"
        f"{ttp_part} {detail}"
    ).rstrip()
