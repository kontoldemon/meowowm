"""Lightweight zero-dependency asyncio HTTP honeypot trap for Cowrie-X."""

from __future__ import annotations

import asyncio
import logging
import uuid
from typing import Any

from ..outputs import EventBus
from ..scoring import RiskScorer
from ..sensor.limits import ConnectionLimiter

logger = logging.getLogger("cowriex.protocols.http")

_DECOY_RESPONSES: dict[str, tuple[int, str, str]] = {
    "/.env": (
        200,
        "text/plain",
        "APP_ENV=production\nDB_HOST=10.0.0.12\nDB_USER=app_prod\nDB_PASS=Pr0d_Decoy_9912!\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
    ),
    "/wp-login.php": (
        200,
        "text/html",
        "<!doctype html><html><head><title>Log In &lsaquo; Production Portal</title></head>"
        "<body><form method='post'><input name='log'><input name='pwd' type='password'><button>Log In</button></form></body></html>",
    ),
    "/admin": (
        200,
        "text/html",
        "<!doctype html><html><head><title>Admin Console</title></head><body><h1>Sign In</h1></body></html>",
    ),
}


def _parse_http_request(raw: bytes) -> tuple[str, str, dict[str, str], str]:
    text = raw.decode("utf-8", errors="ignore")
    head, _, body = text.partition("\r\n\r\n")
    lines = head.splitlines()
    first_line = lines[0] if lines else ""
    parts = first_line.split()
    method = parts[0] if len(parts) >= 1 else "GET"
    path = parts[1] if len(parts) >= 2 else "/"
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers[name.strip().lower()] = value.strip()
    return method, path, headers, body[:1024]


async def start_http_trap(
    host: str,
    port: int,
    bus: EventBus,
    scorer: RiskScorer,
    max_body_bytes: int = 65536,
    limiter: ConnectionLimiter | None = None,
) -> asyncio.Server:
    """Start a lightweight asyncio HTTP decoy trap serving fake /.env and /wp-login.php."""
    limiter = limiter or ConnectionLimiter(max_per_ip=120, max_total=500)

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        if not limiter.acquire_nowait(src_ip):
            logger.warning("HTTP trap rate limit rejected %s", src_ip)
            try:
                await asyncio.wait_for(reader.read(4096), timeout=0.5)
            except (TimeoutError, OSError):
                pass
            try:
                writer.write(
                    b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                await writer.drain()
            except Exception:
                pass
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            return

        session_id = f"http-{uuid.uuid4().hex[:10]}"
        try:
            head = b""
            try:
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError):
                pass
            method, path, headers, _ = _parse_http_request(head)
            try:
                content_length = max(0, int(headers.get("content-length", "0") or 0))
            except ValueError:
                content_length = 0
            body_text = ""
            if content_length > 0:
                to_read = max(0, min(content_length, max_body_bytes - len(head)))
                try:
                    body_raw = await asyncio.wait_for(reader.readexactly(to_read), timeout=5.0)
                except (asyncio.IncompleteReadError, TimeoutError):
                    body_raw = b""
                body_text = body_raw.decode("utf-8", errors="ignore")[:1024]
            clean_path = path.split("?", 1)[0]

            status, content_type, body = _DECOY_RESPONSES.get(
                clean_path,
                (404, "text/plain", "Not Found\n"),
            )
            reason = "OK" if status == 200 else "Not Found"
            resp = (
                f"HTTP/1.1 {status} {reason}\r\n"
                f"Server: nginx/1.24.0 (Ubuntu)\r\n"
                f"Content-Type: {content_type}\r\n"
                f"Content-Length: {len(body.encode('utf-8'))}\r\n"
                f"Connection: close\r\n\r\n"
                f"{body}"
            )
            writer.write(resp.encode("utf-8"))
            await writer.drain()

            is_canary = clean_path in ("/.env", "/wp-login.php", "/admin")
            risk = scorer.score_event(
                session_id,
                "cowriex.honeytoken.access" if is_canary else "cowriex.http.request",
                command=f"{method} {path}",
            )
            event: dict[str, Any] = {
                "eventid": "cowriex.http.request",
                "session": session_id,
                "src_ip": src_ip,
                "src_port": src_port,
                "method": method,
                "path": path,
                "status": status,
                "user_agent": headers.get("user-agent", ""),
                "body": body_text,
                "input": f"{method} {path}",
                **risk,
            }
            await bus.emit(event)
            scorer.close_session(session_id)
        except Exception as exc:
            logger.debug("HTTP trap error from %s: %s", src_ip, exc)
        finally:
            limiter.release_nowait(src_ip)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(_handle, host=host, port=port)
    logger.info("Cowrie-X HTTP trap listening on %s:%d", host, port)
    return server
