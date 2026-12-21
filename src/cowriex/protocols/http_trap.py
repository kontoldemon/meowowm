"""Lightweight zero-dependency asyncio HTTP honeypot trap for Cowrie-X."""

from __future__ import annotations

import asyncio
import logging
import uuid

from ..outputs import EventBus
from ..scoring import RiskScorer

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


async def start_http_trap(
    host: str,
    port: int,
    bus: EventBus,
    scorer: RiskScorer,
    max_body_bytes: int = 65536,
) -> asyncio.Server:
    """Start a lightweight asyncio HTTP decoy trap serving fake /.env and /wp-login.php."""

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        session_id = f"http-{uuid.uuid4().hex[:10]}"
        try:
            raw = await asyncio.wait_for(reader.read(max_body_bytes), timeout=5.0)
            text = raw.decode("utf-8", errors="ignore")
            first_line = text.splitlines()[0] if text else ""
            parts = first_line.split()
            method = parts[0] if len(parts) >= 1 else "GET"
            path = parts[1] if len(parts) >= 2 else "/"

            status, content_type, body = _DECOY_RESPONSES.get(
                path.split("?", 1)[0],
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

            is_canary = path.split("?", 1)[0] in ("/.env", "/wp-login.php", "/admin")
            risk = scorer.score_event(
                session_id,
                "cowriex.honeytoken.access" if is_canary else "cowriex.http.request",
                command=f"{method} {path}",
            )
            await bus.emit(
                {
                    "eventid": "cowriex.http.request",
                    "session": session_id,
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "method": method,
                    "path": path,
                    "status": status,
                    "input": f"{method} {path}",
                    **risk,
                }
            )
            scorer.close_session(session_id)
        except Exception as exc:
            logger.debug("HTTP trap error from %s: %s", src_ip, exc)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(_handle, host=host, port=port)
    logger.info("Cowrie-X HTTP trap listening on %s:%d", host, port)
    return server
