"""Pluggable zero-dependency event outputs for Cowrie-X (JSONL, Console, Webhook, Syslog)."""

from __future__ import annotations

import asyncio
import json
import logging
import socket
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from .config import OutputSettings

logger = logging.getLogger("cowriex.outputs")


_COWRIE_EVENT_MAP: dict[str, str] = {
    "cowriex.session.connect": "cowrie.session.connect",
    "cowriex.session.closed": "cowrie.session.closed",
    "cowriex.client.kex": "cowrie.client.kex",
    "cowriex.login.failed": "cowrie.login.failed",
    "cowriex.login.success": "cowrie.login.success",
    "cowriex.command.input": "cowrie.command.input",
    "cowriex.command.output": "cowrie.command.output",
    "cowriex.session.file_download": "cowrie.session.file_download",
    "cowriex.session.file_upload": "cowrie.session.file_upload",
    "cowriex.session.fuzz": "cowrie.session.fuzz",
    "cowriex.honeytoken.access": "cowrie.honeytoken.access",
    "cowriex.hassh.drop": "cowrie.hassh.drop",
}


class EventBus:
    """Writes Cowrie-compatible JSONL events and dispatches optional Webhook/Syslog alerts."""

    def __init__(self, settings: OutputSettings) -> None:
        self.settings = settings
        self._sensor_name = socket.gethostname()
        self._jsonl_path = Path(settings.jsonl_path)
        if settings.jsonl_enabled:
            self._jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        self._http: httpx.AsyncClient | None = None
        self._write_lock = asyncio.Lock()
        self._syslog_sock: socket.socket | None = None
        if settings.syslog_host:
            self._syslog_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def _format_event(self, event: dict[str, Any]) -> dict[str, Any]:
        payload = {
            "timestamp": datetime.now(UTC).isoformat(),
            **event,
        }
        if self.settings.format.lower() in ("cowrie", "cowrie-compat"):
            raw_id = str(payload.get("eventid", ""))
            payload["eventid"] = _COWRIE_EVENT_MAP.get(raw_id, raw_id.replace("cowriex.", "cowrie.", 1))
            payload.setdefault("sensor", self._sensor_name)
        return payload

    async def emit(self, event: dict[str, Any]) -> None:
        payload = self._format_event(event)
        line = json.dumps(payload, ensure_ascii=False, default=str)

        if self.settings.jsonl_enabled:
            async with self._write_lock:
                await asyncio.to_thread(self._append_jsonl, line)

        if self.settings.console_enabled:
            logger.info(
                "[%s] session=%s src=%s risk=%s %s",
                payload.get("eventid", "event"),
                payload.get("session", "-"),
                payload.get("src_ip", "-"),
                payload.get("risk_score", 0),
                payload.get("input", payload.get("reason", "")),
            )

        if self._syslog_sock and self.settings.syslog_host:
            try:
                msg = f"<134>cowrie-x: {line}".encode("utf-8", errors="ignore")
                self._syslog_sock.sendto(msg, (self.settings.syslog_host, self.settings.syslog_port))
            except OSError as exc:
                logger.debug("Syslog send failed: %s", exc)

        risk = int(payload.get("risk_score", 0) or 0)
        if self.settings.webhook_url and risk >= self.settings.webhook_min_risk:
            await self._send_webhook(payload)

    def _append_jsonl(self, line: str) -> None:
        payload = (line + "\n").encode("utf-8")
        max_bytes = int(self.settings.jsonl_max_bytes)
        if max_bytes > 0:
            try:
                if self._jsonl_path.exists() and self._jsonl_path.stat().st_size + len(payload) > max_bytes:
                    self._rotate_jsonl()
            except OSError as exc:
                logger.debug("JSONL rotation check failed: %s", exc)
        with self._jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")

    def _rotate_jsonl(self) -> None:
        backups = max(0, int(self.settings.jsonl_backup_count))
        if backups == 0:
            self._jsonl_path.unlink(missing_ok=True)
            return
        oldest = self._jsonl_path.with_name(f"{self._jsonl_path.name}.{backups}")
        if oldest.exists():
            oldest.unlink()
        for idx in range(backups - 1, 0, -1):
            src = self._jsonl_path.with_name(f"{self._jsonl_path.name}.{idx}")
            if src.exists():
                src.replace(self._jsonl_path.with_name(f"{self._jsonl_path.name}.{idx + 1}"))
        self._jsonl_path.replace(self._jsonl_path.with_name(f"{self._jsonl_path.name}.1"))

    async def _send_webhook(self, payload: dict[str, Any]) -> None:
        try:
            if self._http is None:
                self._http = httpx.AsyncClient(timeout=5.0)
            await self._http.post(self.settings.webhook_url, json=payload)
        except Exception as exc:
            logger.debug("Webhook dispatch failed: %s", exc)

    async def close(self) -> None:
        if self._http is not None:
            await self._http.aclose()
            self._http = None
        if self._syslog_sock is not None:
            self._syslog_sock.close()
            self._syslog_sock = None
