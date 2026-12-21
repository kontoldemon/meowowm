"""Lightweight zero-dependency asyncio Telnet honeypot trap for Cowrie-X."""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from typing import Any

from ..commands import CommandAdapter
from ..commands.base import commands as cmd_registry
from ..config import Settings
from ..outputs import EventBus
from ..scoring import RiskScorer
from ..sensor.limits import ConnectionLimiter
from ..vfs import VirtualFileSystem
from ..vfs_agent import VFSAgent, VFSContext

logger = logging.getLogger("cowriex.protocols.telnet")

_IAC = 255
_HONEYTOKEN_PATHS = (
    "/root/.aws/credentials",
    "/root/.ssh/id_rsa",
    "/root/prod_backup_credentials.txt",
    "/.env",
    "/tmp/.hidden_miner_config",
)


def _strip_telnet(data: bytes) -> bytes:
    """Best-effort removal of Telnet IAC command sequences from a byte stream."""
    out = bytearray()
    i = 0
    while i < len(data):
        byte = data[i]
        if byte != _IAC:
            out.append(byte)
            i += 1
        elif i + 1 >= len(data):
            break
        else:
            cmd = data[i + 1]
            if cmd == _IAC:
                out.append(_IAC)
                i += 2
            elif cmd in (251, 252, 253, 254):
                i += 3
            else:
                i += 2
    return bytes(out)


def _decode_line(raw: bytes) -> str:
    return _strip_telnet(raw).decode("utf-8", errors="ignore").strip()[:128]


async def _emit(
    bus: EventBus,
    scorer: RiskScorer,
    base: dict[str, Any],
    eventid: str,
    extra: dict[str, Any] | None = None,
    command: str = "",
) -> None:
    risk = scorer.score_event(str(base["session"]), eventid, command=command)
    event: dict[str, Any] = {**base, "eventid": eventid, **risk, **(extra or {})}
    await bus.emit(event)


def _run_local_command(cmd: str, fs: VirtualFileSystem, hostname: str, username: str) -> str | None:
    if any(op in cmd for op in ("|", ";", "&&", "||", "`", "$(", ">", "<")):
        return None
    parts = cmd.split()
    if not parts or cmd_registry.get(parts[0]) is None:
        return None
    try:
        adapter = CommandAdapter(fs=fs, hostname=hostname, username=username)
        return adapter.run(cmd)
    except Exception:
        return None


async def _handle_client(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    settings: Settings,
    bus: EventBus,
    scorer: RiskScorer,
    limiter: ConnectionLimiter,
) -> None:
    peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
    src_ip, src_port = str(peer[0]), int(peer[1])
    if not limiter.acquire_nowait(src_ip):
        logger.warning("Telnet rate limit rejected %s", src_ip)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return

    session_id = f"telnet-{uuid.uuid4().hex[:10]}"
    started = time.time()
    hostname = settings.honeypot.hostname
    base: dict[str, Any] = {
        "session": session_id,
        "src_ip": src_ip,
        "src_port": src_port,
        "username": "",
        "protocol": "telnet",
    }
    agent: VFSAgent | None = None
    try:
        await _emit(bus, scorer, base, "cowriex.session.connect")
        writer.write(f"Welcome to {settings.honeypot.os_version}\r\n\r\n{hostname} login: ".encode("utf-8", errors="ignore"))
        await writer.drain()
        username = _decode_line(await asyncio.wait_for(reader.readuntil(b"\n"), timeout=15)) or "root"
        username = username[:64]
        base["username"] = username

        writer.write(b"Password: ")
        await writer.drain()
        password = _decode_line(await asyncio.wait_for(reader.readuntil(b"\n"), timeout=15))[:128]
        await _emit(bus, scorer, base, "cowriex.login.success", {"password": password})

        fs = VirtualFileSystem.for_deception(settings.deception.level, settings.deception.seed_canary_keys)
        agent = VFSAgent(
            settings.llm,
            VFSContext(
                hostname=hostname,
                os_version=settings.honeypot.os_version,
                username=username,
            ),
        )
        prompt = f"{username}@{hostname}:~$ "
        writer.write(prompt.encode("utf-8", errors="ignore"))
        await writer.drain()

        while True:
            cmd = _decode_line(await asyncio.wait_for(reader.readuntil(b"\n"), timeout=120))
            if not cmd:
                writer.write(prompt.encode("utf-8", errors="ignore"))
                await writer.drain()
                continue
            if cmd in ("exit", "logout", "quit"):
                writer.write(b"logout\r\n")
                await writer.drain()
                break

            await _emit(bus, scorer, base, "cowriex.command.input", {"input": cmd}, command=cmd)
            for token_path in _HONEYTOKEN_PATHS:
                if token_path in cmd or token_path.rsplit("/", 1)[-1] in cmd:
                    await _emit(
                        bus,
                        scorer,
                        base,
                        "cowriex.honeytoken.access",
                        {"input": cmd, "honeytoken": token_path},
                        command=cmd,
                    )
                    break

            output = _run_local_command(cmd, fs, hostname, username)
            if output is None:
                output = await agent.run_command(cmd)
            rendered = output.replace("\n", "\r\n") + ("\r\n" if output and not output.endswith("\n") else "")
            writer.write(rendered.encode("utf-8", errors="ignore"))
            writer.write(prompt.encode("utf-8", errors="ignore"))
            await writer.drain()
            await _emit(bus, scorer, base, "cowriex.command.output", {"input": cmd, "output": output[:4000]}, command=cmd)
    except (TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, OSError):
        pass
    except Exception as exc:
        logger.debug("Telnet trap error from %s: %s", src_ip, exc)
    finally:
        try:
            await _emit(bus, scorer, base, "cowriex.session.closed", {"duration": round(time.time() - started, 3)})
        except Exception:
            pass
        if agent is not None:
            try:
                await agent.close()
            except Exception:
                pass
        limiter.release_nowait(src_ip)
        scorer.close_session(session_id)
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def start_telnet_trap(
    host: str,
    port: int,
    bus: EventBus,
    scorer: RiskScorer,
    settings: Settings,
) -> asyncio.Server:
    """Start an async Telnet decoy listener that routes commands through the VFS/mock."""
    limiter = ConnectionLimiter(
        max_per_ip=settings.honeypot.max_per_ip_per_minute,
        max_total=settings.honeypot.max_connections,
    )
    server = await asyncio.start_server(
        lambda reader, writer: _handle_client(reader, writer, settings, bus, scorer, limiter),
        host=host,
        port=port,
    )
    logger.info("Cowrie-X Telnet trap listening on %s:%d", host, port)
    return server
