"""Lightweight zero-dependency asyncio UDP DNS honeypot trap for Cowrie-X."""

from __future__ import annotations

import asyncio
import logging
import socket
import struct
import uuid

from ..outputs import EventBus
from ..scoring import RiskScorer
from ..sensor.limits import ConnectionLimiter

logger = logging.getLogger("cowriex.protocols.dns")

_QTYPE_NAMES: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    255: "ANY",
}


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


def _parse_question(packet: bytes) -> tuple[str, int, int]:
    qname, qend = _parse_qname(packet)
    qtype = 0
    if 16 <= qend <= len(packet):
        qtype = struct.unpack("!H", packet[qend - 4 : qend - 2])[0]
    return qname, qend, qtype


def _build_response(packet: bytes, qend: int, reply_ip: str = "10.0.0.4", qtype: int = 1) -> bytes:
    """Build a minimal valid DNS response; only A queries receive an answer record."""
    txid = packet[:2]
    flags = b"\x81\x80"
    question = packet[12:qend]
    if qtype != 1:
        return txid + flags + struct.pack("!HHHH", 1, 0, 0, 0) + question
    counts = struct.pack("!HHHH", 1, 1, 0, 0)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(reply_ip)
    return txid + flags + counts + question + answer


def _build_a_response(packet: bytes, qend: int, reply_ip: str = "10.0.0.4") -> bytes:
    """Backward-compatible A-record response builder."""
    return _build_response(packet, qend, reply_ip, qtype=1)


class _DNSTrapProtocol(asyncio.DatagramProtocol):
    def __init__(
        self,
        bus: EventBus,
        scorer: RiskScorer,
        reply_ip: str = "10.0.0.4",
        limiter: ConnectionLimiter | None = None,
    ) -> None:
        self.bus = bus
        self.scorer = scorer
        self.reply_ip = reply_ip
        self.limiter = limiter
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        src_ip, src_port = str(addr[0]), int(addr[1])
        acquired = self.limiter.acquire_nowait(src_ip) if self.limiter is not None else True
        if not acquired:
            return
        try:
            qname, qend, qtype = _parse_question(data)
            if not qname or qend > len(data):
                return
            if self.transport is not None:
                try:
                    self.transport.sendto(_build_response(data, qend, self.reply_ip, qtype), addr)
                except OSError:
                    pass
            qtype_name = _QTYPE_NAMES.get(qtype, str(qtype))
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
                        "qtype": qtype,
                        "qtype_name": qtype_name,
                        "reply_ip": self.reply_ip if qtype == 1 else "",
                        "input": f"DNS {qtype_name} {qname}",
                        **risk,
                    }
                )
            )
        finally:
            if self.limiter is not None:
                self.limiter.release_nowait(src_ip)


async def start_dns_trap(
    host: str,
    port: int,
    bus: EventBus,
    scorer: RiskScorer,
    reply_ip: str = "10.0.0.4",
    limiter: ConnectionLimiter | None = None,
) -> asyncio.DatagramTransport:
    limiter = limiter or ConnectionLimiter(max_per_ip=200, max_total=1000)
    loop = asyncio.get_running_loop()
    transport, _proto = await loop.create_datagram_endpoint(
        lambda: _DNSTrapProtocol(bus, scorer, reply_ip=reply_ip, limiter=limiter),
        local_addr=(host, port),
    )
    logger.info("Cowrie-X DNS trap listening on %s:%d (reply=%s)", host, port, reply_ip)
    return transport
