"""Lightweight zero-dependency asyncio UDP DNS honeypot trap for Cowrie-X."""

from __future__ import annotations

import asyncio
import logging
import socket
import struct
import uuid

from ..outputs import EventBus
from ..scoring import RiskScorer

logger = logging.getLogger("cowriex.protocols.dns")


def _parse_qname(packet: bytes) -> tuple[str, int]:
    """Parse the queried domain name from a raw DNS request packet."""
    if len(packet) < 13:
        return "", 12
    idx = 12
    labels: list[str] = []
    while idx < len(packet):
        length = packet[idx]
        idx += 1
        if length == 0:
            break
        if length > 63 or idx + length > len(packet):
            return "", idx
        labels.append(packet[idx : idx + length].decode("ascii", errors="ignore"))
        idx += length
    return ".".join(labels), idx + 4


def _build_a_response(packet: bytes, qend: int, reply_ip: str = "10.0.0.4") -> bytes:
    """Build a minimal valid DNS A-record response pointing to a decoy private IP."""
    txid = packet[:2]
    flags = b"\x81\x80"
    counts = struct.pack("!HHHH", 1, 1, 0, 0)
    question = packet[12:qend]
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(reply_ip)
    return txid + flags + counts + question + answer


class _DNSTrapProtocol(asyncio.DatagramProtocol):
    def __init__(self, bus: EventBus, scorer: RiskScorer, reply_ip: str = "10.0.0.4") -> None:
        self.bus = bus
        self.scorer = scorer
        self.reply_ip = reply_ip
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        src_ip, src_port = str(addr[0]), int(addr[1])
        qname, qend = _parse_qname(data)
        if not qname or qend > len(data):
            return
        if self.transport is not None:
            try:
                self.transport.sendto(_build_a_response(data, qend, self.reply_ip), addr)
            except OSError:
                pass
        session_id = f"dns-{uuid.uuid4().hex[:10]}"
        risk = self.scorer.score_event(session_id, "cowriex.dns.query", command=f"dns {qname}")
        self.scorer.close_session(session_id)
        asyncio.create_task(
            self.bus.emit(
                {
                    "eventid": "cowriex.dns.query",
                    "session": session_id,
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "qname": qname,
                    "reply_ip": self.reply_ip,
                    "input": f"DNS A {qname}",
                    **risk,
                }
            )
        )


async def start_dns_trap(
    host: str,
    port: int,
    bus: EventBus,
    scorer: RiskScorer,
    reply_ip: str = "10.0.0.4",
) -> asyncio.DatagramTransport:
    loop = asyncio.get_running_loop()
    transport, _proto = await loop.create_datagram_endpoint(
        lambda: _DNSTrapProtocol(bus, scorer, reply_ip=reply_ip),
        local_addr=(host, port),
    )
    logger.info("Cowrie-X DNS trap listening on %s:%d (reply=%s)", host, port, reply_ip)
    return transport
