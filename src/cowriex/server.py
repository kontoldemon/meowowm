"""Standalone async server runner for Cowrie-X."""

from __future__ import annotations

import logging
from pathlib import Path

import asyncssh

from .anomaly import CommandAnomalyDetector
from .config import Settings
from .hassh import HASSHDNA
from .outputs import EventBus
from .scoring import RiskScorer
from .sensor.limits import ConnectionLimiter
from .sensor.ssh import CowrieXSSHServer

logger = logging.getLogger("cowriex.server")


def ensure_host_key(key_path: Path) -> Path:
    """Generate a persistent Ed25519 SSH host key if one does not exist."""
    if not key_path.exists():
        key_path.parent.mkdir(parents=True, exist_ok=True)
        key = asyncssh.generate_private_key("ssh-ed25519")
        key.write_private_key(str(key_path))
        logger.info("Generated SSH host key at %s", key_path)
    return key_path


async def start_server(settings: Settings) -> tuple[asyncssh.SSHAcceptor, EventBus]:
    host_key = ensure_host_key(Path(settings.honeypot.host_key_path))
    bus = EventBus(settings.output)
    scorer = RiskScorer()
    hassh_dna = HASSHDNA()
    limiter = ConnectionLimiter(
        max_total=settings.honeypot.max_connections,
        max_per_ip=settings.honeypot.max_per_ip_per_minute,
    )
    anomaly = (
        CommandAnomalyDetector(
            state_path=settings.anomaly.state_path,
            window_size=settings.anomaly.window_size,
        )
        if settings.anomaly.enabled
        else None
    )

    banner = settings.honeypot.ssh_banner.removeprefix("SSH-2.0-")
    server = await asyncssh.create_server(
        lambda: CowrieXSSHServer(
            settings=settings,
            bus=bus,
            scorer=scorer,
            hassh_dna=hassh_dna,
            limiter=limiter,
            anomaly_detector=anomaly,
        ),
        host=settings.honeypot.listen_host,
        port=settings.honeypot.ssh_port,
        server_host_keys=[str(host_key)],
        server_version=banner,
        gss_host=None,
    )
    logger.info(
        "Cowrie-X SSH honeypot listening on %s:%d (banner=%s, jsonl=%s)",
        settings.honeypot.listen_host,
        settings.honeypot.ssh_port,
        banner,
        settings.output.jsonl_path if settings.output.jsonl_enabled else "disabled",
    )
    return server, bus


async def run_forever(settings: Settings) -> None:
    server, bus = await start_server(settings)
    try:
        await server.wait_closed()
    finally:
        server.close()
        await bus.close()
