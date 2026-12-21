"""AsyncSSH honeypot server for Cowrie-X."""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from typing import Any

import asyncssh

from ..anomaly import CommandAnomalyDetector
from ..config import Settings
from ..geoip import enrich as geo_enrich
from ..hassh import HASSHDNA, hassh_action_applies, infer_client_software, is_synthetic_hassh
from ..outputs import EventBus
from ..scoring import RiskScorer
from .fingerprint import extract_hassh
from .limits import ConnectionLimiter
from .session import CowrieXSession
from .tty import TTYLogger

logger = logging.getLogger("cowriex.sensor.ssh")


class CowrieXSSHServer(asyncssh.SSHServer):
    """Standalone AsyncSSH honeypot with HASSH fingerprinting, realistic auth pacing, and VFS."""

    def __init__(
        self,
        settings: Settings,
        bus: EventBus,
        scorer: RiskScorer,
        hassh_dna: HASSHDNA,
        limiter: ConnectionLimiter,
        anomaly_detector: CommandAnomalyDetector | None = None,
    ) -> None:
        self.settings = settings
        self.bus = bus
        self.scorer = scorer
        self.hassh_dna = hassh_dna
        self.limiter = limiter
        self.anomaly_detector = anomaly_detector
        self.session_id = uuid.uuid4().hex[:12]
        self.conn: asyncssh.SSHServerConnection | None = None
        self.src_ip = ""
        self.src_port = 0
        self.username = ""
        self.hassh: str | None = None
        self.hassh_algorithms: str | None = None
        self.hassh_threat_level = ""
        self.client_version: str | None = None
        self.started_at = time.time()
        self._auth_attempts = 0
        self._accepted = False
        self._tty_logger = TTYLogger(
            self.session_id,
            log_dir=settings.honeypot.tty_log_dir if settings.honeypot.enable_tty_log else None,
        )

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self.conn = conn
        peer = conn.get_extra_info("peername")
        if peer:
            self.src_ip = str(peer[0])
            self.src_port = int(peer[1])

        if not self.limiter.acquire_nowait(self.src_ip):
            logger.warning("Rate limit rejected %s (active=%d)", self.src_ip, self.limiter.total)
            conn.close()
            return
        self._accepted = True
        asyncio.create_task(self.emit_event("cowriex.session.connect", {}))

    def connection_lost(self, exc: Exception | None) -> None:
        duration = round(time.time() - self.started_at, 3)
        if self.hassh is None and self.conn is not None and self.settings.fingerprinting.enable_hassh:
            self._capture_hassh()
        if self._accepted:
            self.limiter.release_nowait(self.src_ip)
            self._accepted = False
        self._tty_logger.close()
        asyncio.create_task(
            self.emit_event("cowriex.session.closed", {"duration": duration})
        )
        self.scorer.close_session(self.session_id)

    def _capture_hassh(self) -> None:
        if self.conn is None:
            return
        try:
            version = str(self.conn.get_extra_info("client_version", "") or "")
            if version:
                self.client_version = version
            hassh_hash, algos = extract_hassh(self.conn)
            if hassh_hash and not is_synthetic_hassh(hassh_hash, algos):
                self.hassh = hassh_hash
                self.hassh_algorithms = algos
                self.hassh_dna.record_sighting(hassh_hash, self.src_ip)
                intel = self.hassh_dna.lookup(hassh_hash)
                self.hassh_threat_level = str(intel.get("threat_level", ""))
                if self.client_version:
                    inferred = infer_client_software(self.client_version)
                    if intel.get("client_software") == "unknown" and inferred:
                        intel = {**intel, "client_software": inferred}
                asyncio.create_task(
                    self.emit_event(
                        "cowriex.client.kex",
                        {
                            "hassh": hassh_hash,
                            "hassh_algorithms": algos,
                            "client_version": self.client_version or "",
                            "hassh_intel": intel,
                        },
                    )
                )
        except Exception as exc:
            logger.debug("HASSH capture error: %s", exc)

    def begin_auth(self, username: str) -> bool:
        self.username = username
        if self.settings.fingerprinting.enable_hassh and self.hassh is None:
            self._capture_hassh()
        if (
            self.hassh
            and hassh_action_applies(
                self.settings.deception.hassh_action,
                self.settings.deception.hassh_threshold,
                self.hassh_dna.lookup(self.hassh),
            )
        ):
            asyncio.create_task(
                self.emit_event(
                    "cowriex.hassh.drop",
                    {"hassh": self.hassh, "username": username, "reason": "malicious_hassh"},
                )
            )
            if self.conn is not None:
                self.conn.close()
            return False
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        return self._authenticate(username, password, method="password")

    def kbdint_auth_supported(self) -> bool:
        return True

    def get_kbdint_challenge(
        self, username: str, lang: str, submethods: str
    ) -> tuple[str, str, str, list[tuple[str, bool]]]:
        self.username = username
        if self.settings.fingerprinting.enable_hassh and self.hassh is None:
            self._capture_hassh()
        return ("", "", "", [("Password: ", False)])

    def validate_kbdint_response(self, username: str, responses: list[str]) -> bool:
        password = str(responses[0]) if responses else ""
        return self._authenticate(username, password, method="keyboard-interactive")

    def _authenticate(self, username: str, password: str, *, method: str) -> bool:
        self.username = username
        self._auth_attempts += 1
        accept_after = max(1, int(self.settings.honeypot.auth_accept_after))
        diagnostic = {
            "username": username,
            "password": password,
            "method": method,
            "attempt": self._auth_attempts,
        }
        if self._auth_attempts < accept_after:
            asyncio.create_task(self.emit_event("cowriex.login.failed", diagnostic))
            return False
        asyncio.create_task(self.emit_event("cowriex.login.success", diagnostic))
        return True

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        key_type = ""
        fingerprint = ""
        try:
            key_type = str(key.get_algorithm() or "")
        except Exception:
            pass
        try:
            fingerprint = str(key.get_fingerprint() or "")
        except Exception:
            pass
        asyncio.create_task(
            self.emit_event(
                "cowriex.login.failed",
                {
                    "username": username,
                    "method": "publickey",
                    "key_type": key_type,
                    "key_fingerprint": fingerprint,
                },
            )
        )
        return False

    def session_requested(self) -> CowrieXSession:
        return CowrieXSession(self)

    async def emit_event(self, eventid: str, extra: dict[str, Any]) -> None:
        command = str(extra.get("input", "") or "")
        risk_info = self.scorer.score_event(
            self.session_id,
            eventid,
            command=command,
            hassh_threat_level=self.hassh_threat_level,
        )
        geo: dict[str, Any] = {}
        if self.src_ip and self.settings.fingerprinting.geoip_db_path:
            try:
                geo = geo_enrich(self.src_ip, self.settings.fingerprinting.geoip_db_path) or {}
            except Exception:
                geo = {}

        event: dict[str, Any] = {
            "eventid": eventid,
            "session": self.session_id,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "username": self.username,
            "hassh": self.hassh or "",
            "client_version": self.client_version or "",
            **risk_info,
            **({"geo": geo} if geo else {}),
            **extra,
        }
        await self.bus.emit(event)
