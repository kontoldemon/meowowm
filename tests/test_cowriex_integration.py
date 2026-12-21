"""HTTP-server-backed and live-sensor integration tests for Cowrie-X."""

from __future__ import annotations

import asyncio
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import asyncssh
import pytest

from cowriex import geoip
from cowriex.config import LLMSettings, OutputSettings, Settings
from cowriex.hassh import HASSHDNA
from cowriex.outputs import EventBus
from cowriex.protocols.dns_trap import start_dns_trap
from cowriex.protocols.http_trap import start_http_trap
from cowriex.protocols.telnet_trap import start_telnet_trap
from cowriex.scoring import RiskScorer
from cowriex.sensor.limits import ConnectionLimiter
from cowriex.server import run_forever, start_server
from cowriex.vfs_agent import VFSAgent, VFSContext


def _settings(tmp_path: Path) -> Settings:
    settings = Settings()
    settings.honeypot.listen_host = "127.0.0.1"
    settings.honeypot.ssh_port = 0
    settings.honeypot.host_key_path = str(tmp_path / "host_ed25519")
    settings.honeypot.enable_tty_log = False
    settings.honeypot.auth_accept_after = 1
    settings.honeypot.banner_delay = 0.0
    settings.anomaly.enabled = False
    settings.output.jsonl_path = str(tmp_path / "events.jsonl")
    settings.output.console_enabled = False
    return settings


def _read_events(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class _CapturedHTTP:
    """Tiny local HTTP server that records POST bodies and headers."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.headers: list[dict[str, str]] = []
        self.response_body: bytes = b"{}"
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                try:
                    owner.requests.append(json.loads(raw.decode("utf-8")))
                except ValueError:
                    owner.requests.append({"raw": raw.decode("utf-8", errors="replace")})
                owner.headers.append({k.lower(): v for k, v in self.headers.items()})
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(owner.response_body)))
                self.end_headers()
                self.wfile.write(owner.response_body)

            def log_message(self, *args: Any) -> None:
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        host, port = self.server.server_address[:2]
        return f"http://{host}:{port}/v1/chat/completions"

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


@pytest.mark.asyncio
async def test_live_interactive_shell_accepts_commands(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    server, bus = await start_server(settings)
    try:
        port = server.sockets[0].getsockname()[1]
        async with asyncssh.connect(
            "127.0.0.1",
            port=port,
            username="root",
            password="pw",
            known_hosts=None,
            config=None,
            gss_host=None,
            preferred_auth="password",
        ) as conn:
            proc = await conn.create_process(term_type="xterm", encoding="utf-8")

            async def _read_all() -> str:
                chunks: list[str] = []
                while True:
                    chunk = await proc.stdout.read(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
                return "".join(chunks)

            reader = asyncio.create_task(_read_all())
            await asyncio.sleep(0.2)
            proc.stdin.write("id\n")
            await proc.stdin.drain()
            await asyncio.sleep(0.4)
            proc.stdin.write("exit\n")
            await proc.stdin.drain()
            output = await asyncio.wait_for(reader, timeout=3)
            await proc.wait()
    finally:
        server.close()
        await server.wait_closed()
        await bus.close()

    assert "uid=0(root)" in output
    assert "logout" in output
    events = _read_events(tmp_path / "events.jsonl")
    event_ids = {ev["eventid"] for ev in events}
    assert {"cowriex.command.input", "cowriex.command.output"} <= event_ids


@pytest.mark.asyncio
async def test_live_hassh_drop_mode(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(
        HASSHDNA,
        "lookup",
        lambda self, hassh: {
            "client_software": "Evil SSH",
            "botnet_family": "Botnet",
            "threat_level": "critical",
        },
    )
    settings = _settings(tmp_path)
    settings.deception.hassh_action = "drop"
    settings.deception.hassh_threshold = 80
    server, bus = await start_server(settings)
    try:
        port = server.sockets[0].getsockname()[1]
        with pytest.raises((asyncssh.DisconnectError, asyncssh.PermissionDenied)):
            await asyncssh.connect(
                "127.0.0.1",
                port=port,
                username="root",
                password="pw",
                known_hosts=None,
                config=None,
                gss_host=None,
                preferred_auth="password",
            )
        await asyncio.sleep(0.2)
    finally:
        server.close()
        await server.wait_closed()
        await bus.close()

    events = _read_events(tmp_path / "events.jsonl")
    assert any(ev["eventid"] == "cowriex.hassh.drop" for ev in events)


@pytest.mark.asyncio
async def test_llm_http_path_and_prompt_redaction() -> None:
    fake = _CapturedHTTP()
    fake.response_body = json.dumps({"choices": [{"message": {"content": "llm-output\n"}}]}).encode()
    fake.start()
    try:
        settings = LLMSettings(provider="openai", endpoint=fake.url, api_key="test-key", enable_sandbox=False)
        agent = VFSAgent(settings, VFSContext(hostname="prod-node-01", os_version="Ubuntu 24.04.1 LTS"))
        try:
            output, mode = await agent.run_command_with_mode("customtool --password=supersecret123")
        finally:
            await agent.close()
    finally:
        fake.stop()

    assert mode == "llm"
    assert output == "llm-output"
    assert fake.requests
    prompt = fake.requests[0]["messages"][0]["content"]
    assert "supersecret123" not in prompt
    assert "[REDACTED]" in prompt
    assert fake.headers[0].get("authorization") == "Bearer test-key"


@pytest.mark.asyncio
async def test_eventbus_webhook_syslog_and_cowrie_format() -> None:
    fake = _CapturedHTTP()
    fake.start()
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    udp.settimeout(2.0)
    try:
        bus = EventBus(
            OutputSettings(
                format="cowrie",
                jsonl_enabled=False,
                console_enabled=False,
                webhook_url=fake.url,
                webhook_min_risk=70,
                syslog_host="127.0.0.1",
                syslog_port=udp.getsockname()[1],
            )
        )
        await bus.emit(
            {"eventid": "cowriex.honeytoken.access", "session": "s1", "src_ip": "203.0.113.5", "risk_score": 80}
        )
        await bus.emit({"eventid": "cowriex.session.connect", "session": "s1", "src_ip": "203.0.113.5", "risk_score": 5})
        datagram, _ = udp.recvfrom(8192)
        await bus.close()
    finally:
        udp.close()
        fake.stop()

    assert len(fake.requests) == 1
    hook = fake.requests[0]
    assert hook["eventid"] == "cowrie.honeytoken.access"
    assert hook["sensor"]
    assert b"cowrie.honeytoken.access" in datagram


def test_cowrie_format_maps_remaining_event_ids() -> None:
    bus = EventBus(OutputSettings(jsonl_enabled=False, console_enabled=False, format="cowrie"))
    pairs = {
        "cowriex.client.kex": "cowrie.client.kex",
        "cowriex.command.output": "cowrie.command.output",
        "cowriex.hassh.drop": "cowrie.hassh.drop",
        "cowriex.http.request": "cowrie.http.request",
    }
    for raw, expected in pairs.items():
        payload = bus._format_event({"eventid": raw})
        assert payload["eventid"] == expected
        assert payload["sensor"]


def test_geoip_mmdb_reader_branch(monkeypatch) -> None:
    class _Obj:
        def __init__(self, **kwargs: Any) -> None:
            self.__dict__.update(kwargs)

    class _FakeReader:
        def city(self, ip: str) -> Any:
            return _Obj(
                country=_Obj(iso_code="US", name="United States"),
                city=_Obj(name="Ashburn"),
                continent=_Obj(code="NA"),
                location=_Obj(latitude=39.0, longitude=-77.0, time_zone="America/New_York"),
            )

    monkeypatch.setattr(geoip, "_geoip_reader", _FakeReader())
    geo = geoip.enrich("8.8.8.8", "")
    assert geo["country_code"] == "US"
    assert geo["city"] == "Ashburn"
    assert geo["timezone"] == "America/New_York"

    private = geoip.enrich("10.0.0.5", "")
    assert private["country_code"] == "PV"


@pytest.mark.asyncio
async def test_run_forever_starts_http_trap(tmp_path: Path) -> None:
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    http_port = probe.getsockname()[1]
    probe.close()

    settings = _settings(tmp_path)
    settings.protocols.http.enabled = True
    settings.protocols.http.listen_host = "127.0.0.1"
    settings.protocols.http.port = http_port

    task = asyncio.create_task(run_forever(settings))
    try:
        reader = writer = None
        for _ in range(50):
            if task.done():
                break
            try:
                reader, writer = await asyncio.open_connection("127.0.0.1", http_port)
                break
            except OSError:
                await asyncio.sleep(0.05)
        assert reader is not None and writer is not None
        writer.write(b"GET /.env HTTP/1.1\r\nHost: x\r\n\r\n")
        await writer.drain()
        response = await asyncio.wait_for(reader.read(2048), timeout=2)
        assert b"200 OK" in response
        writer.close()
        await writer.wait_closed()
        await asyncio.sleep(0.2)
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    events = _read_events(tmp_path / "events.jsonl")
    assert any(ev["eventid"] == "cowriex.http.request" for ev in events)


@pytest.mark.asyncio
async def test_telnet_trap_login_and_commands(tmp_path: Path) -> None:
    jsonl = tmp_path / "telnet.jsonl"
    bus = EventBus(OutputSettings(jsonl_path=str(jsonl), console_enabled=False))
    scorer = RiskScorer()
    server = await start_telnet_trap("127.0.0.1", 0, bus, scorer, _settings(tmp_path))
    try:
        port = server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        banner = await asyncio.wait_for(reader.readuntil(b"login: "), timeout=2)
        assert b"Welcome to" in banner
        writer.write(b"\xff\xfb\x01root\r\n")
        await writer.drain()
        await asyncio.wait_for(reader.readuntil(b"Password: "), timeout=2)
        writer.write(b"toor\r\n")
        await writer.drain()
        prompt = await asyncio.wait_for(reader.readuntil(b"$ "), timeout=2)
        assert b"root@prod-node-01" in prompt

        writer.write(b"id\r\n")
        await writer.drain()
        out = await asyncio.wait_for(reader.readuntil(b"$ "), timeout=3)
        assert b"uid=0(root)" in out

        writer.write(b"cat /root/.aws/credentials\r\n")
        await writer.drain()
        creds = await asyncio.wait_for(reader.readuntil(b"$ "), timeout=3)
        assert b"AKIA" in creds

        writer.write(b"exit\r\n")
        await writer.drain()
        closing = await asyncio.wait_for(reader.read(), timeout=2)
        assert b"logout" in closing
        writer.close()
        await writer.wait_closed()
        await asyncio.sleep(0.2)
    finally:
        server.close()
        await server.wait_closed()
        await bus.close()

    events = _read_events(jsonl)
    event_ids = {ev["eventid"] for ev in events}
    assert {"cowriex.session.connect", "cowriex.login.success", "cowriex.command.input"} <= event_ids
    assert {"cowriex.command.output", "cowriex.honeytoken.access", "cowriex.session.closed"} <= event_ids
    assert all(ev.get("protocol") == "telnet" for ev in events)
    login = next(ev for ev in events if ev["eventid"] == "cowriex.login.success")
    assert login["username"] == "root"
    assert login["password"] == "toor"


@pytest.mark.asyncio
async def test_run_forever_starts_telnet_trap(tmp_path: Path) -> None:
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    telnet_port = probe.getsockname()[1]
    probe.close()

    settings = _settings(tmp_path)
    settings.protocols.telnet.enabled = True
    settings.protocols.telnet.listen_host = "127.0.0.1"
    settings.protocols.telnet.port = telnet_port

    task = asyncio.create_task(run_forever(settings))
    try:
        reader = writer = None
        for _ in range(50):
            if task.done():
                break
            try:
                reader, writer = await asyncio.open_connection("127.0.0.1", telnet_port)
                break
            except OSError:
                await asyncio.sleep(0.05)
        assert reader is not None and writer is not None
        banner = await asyncio.wait_for(reader.readuntil(b"login: "), timeout=2)
        assert b"login: " in banner
        writer.close()
        await writer.wait_closed()
        await asyncio.sleep(0.2)
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    events = _read_events(tmp_path / "events.jsonl")
    assert any(ev["eventid"] == "cowriex.session.connect" and ev.get("protocol") == "telnet" for ev in events)


def test_telnet_strip_iac_sequences() -> None:
    from cowriex.protocols.telnet_trap import _strip_telnet

    assert _strip_telnet(b"\xff\xfd\x01root\n") == b"root\n"
    assert _strip_telnet(b"\xff\xff") == b"\xff"
    assert _strip_telnet(b"\xff") == b""
    assert _strip_telnet(b"id\n") == b"id\n"


@pytest.mark.asyncio
async def test_live_keyboard_interactive_auth(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    server, bus = await start_server(settings)
    try:
        port = server.sockets[0].getsockname()[1]
        async with asyncssh.connect(
            "127.0.0.1",
            port=port,
            username="admin",
            password="kbd-secret",
            known_hosts=None,
            config=None,
            gss_host=None,
            preferred_auth="keyboard-interactive",
        ) as conn:
            result = await conn.run("whoami", check=False)
            assert "admin" in (result.stdout or "")
        await asyncio.sleep(0.2)
    finally:
        server.close()
        await server.wait_closed()
        await bus.close()

    events = _read_events(tmp_path / "events.jsonl")
    success = next(ev for ev in events if ev["eventid"] == "cowriex.login.success")
    assert success["method"] == "keyboard-interactive"
    assert success["username"] == "admin"
    assert success["password"] == "kbd-secret"
    command_input = next(ev for ev in events if ev["eventid"] == "cowriex.command.input")
    assert command_input["input"] == "whoami"


@pytest.mark.asyncio
async def test_live_public_key_auth_capture(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    server, bus = await start_server(settings)
    key = asyncssh.generate_private_key("ssh-ed25519")
    try:
        port = server.sockets[0].getsockname()[1]
        with pytest.raises((asyncssh.PermissionDenied, asyncssh.DisconnectError)):
            await asyncssh.connect(
                "127.0.0.1",
                port=port,
                username="root",
                client_keys=[key],
                known_hosts=None,
                config=None,
                gss_host=None,
                preferred_auth="publickey",
            )
        await asyncio.sleep(0.2)
    finally:
        server.close()
        await server.wait_closed()
        await bus.close()

    events = _read_events(tmp_path / "events.jsonl")
    failed = [ev for ev in events if ev["eventid"] == "cowriex.login.failed"]
    assert failed
    event = failed[0]
    assert event["method"] == "publickey"
    assert event["key_type"] == "ssh-ed25519"
    assert event["key_fingerprint"].startswith("SHA256:")


@pytest.mark.asyncio
async def test_http_trap_captures_agent_body_and_rate_limits(tmp_path: Path) -> None:
    jsonl = tmp_path / "http.jsonl"
    bus = EventBus(OutputSettings(jsonl_path=str(jsonl), console_enabled=False))
    scorer = RiskScorer()
    limiter = ConnectionLimiter(max_per_ip=1, max_total=10)
    server = await start_http_trap("127.0.0.1", 0, bus, scorer, limiter=limiter)
    try:
        port = server.sockets[0].getsockname()[1]
        payload = b"log=admin&pwd=hunter2"
        request = (
            b"POST /wp-login.php HTTP/1.1\r\n"
            b"Host: victim.test\r\n"
            b"User-Agent: evil-bot/1.0\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\n"
            + f"Content-Length: {len(payload)}\r\n\r\n".encode()
            + payload
        )
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(request)
        await writer.drain()
        response = await asyncio.wait_for(reader.read(4096), timeout=2)
        assert b"200 OK" in response
        writer.close()
        await writer.wait_closed()

        reader2, writer2 = await asyncio.open_connection("127.0.0.1", port)
        writer2.write(b"GET /.env HTTP/1.1\r\nHost: x\r\n\r\n")
        await writer2.drain()
        response2 = await asyncio.wait_for(reader2.read(4096), timeout=2)
        assert b"429 Too Many Requests" in response2
        writer2.close()
        await writer2.wait_closed()
        await asyncio.sleep(0.2)
    finally:
        server.close()
        await server.wait_closed()
        await bus.close()

    events = _read_events(jsonl)
    assert len(events) == 1
    event = events[0]
    assert event["eventid"] == "cowriex.http.request"
    assert event["method"] == "POST"
    assert event["path"] == "/wp-login.php"
    assert event["user_agent"] == "evil-bot/1.0"
    assert event["body"] == "log=admin&pwd=hunter2"


@pytest.mark.asyncio
async def test_dns_trap_logs_qtype_and_answers_only_a(tmp_path: Path) -> None:
    jsonl = tmp_path / "dns.jsonl"
    bus = EventBus(OutputSettings(jsonl_path=str(jsonl), console_enabled=False))
    scorer = RiskScorer()
    transport = await start_dns_trap("127.0.0.1", 0, bus, scorer, reply_ip="10.0.0.4")
    try:
        port = transport.get_extra_info("sockname")[1]

        def _exchange(query: bytes) -> bytes:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(2.0)
            try:
                sock.sendto(query, ("127.0.0.1", port))
                data, _ = sock.recvfrom(512)
                return data
            finally:
                sock.close()

        a_query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
        aaaa_query = b"\x12\x35\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x1c\x00\x01"
        a_reply = await asyncio.to_thread(_exchange, a_query)
        aaaa_reply = await asyncio.to_thread(_exchange, aaaa_query)
        assert socket.inet_aton("10.0.0.4") in a_reply
        assert aaaa_reply[:2] == b"\x12\x35"
        assert socket.inet_aton("10.0.0.4") not in aaaa_reply
        await asyncio.sleep(0.2)
    finally:
        transport.close()
        await bus.close()

    events = _read_events(jsonl)
    by_type = {ev["qtype"]: ev for ev in events}
    assert by_type[1]["qtype_name"] == "A"
    assert by_type[28]["qtype_name"] == "AAAA"
    assert by_type[28]["reply_ip"] == ""


@pytest.mark.asyncio
async def test_run_forever_starts_dns_trap(tmp_path: Path) -> None:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.bind(("127.0.0.1", 0))
    dns_port = probe.getsockname()[1]
    probe.close()

    settings = _settings(tmp_path)
    settings.protocols.dns.enabled = True
    settings.protocols.dns.listen_host = "127.0.0.1"
    settings.protocols.dns.port = dns_port

    query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"

    def _ask() -> bytes | None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.2)
        try:
            sock.sendto(query, ("127.0.0.1", dns_port))
            data, _ = sock.recvfrom(512)
            return data
        except OSError:
            return None
        finally:
            sock.close()

    task = asyncio.create_task(run_forever(settings))
    try:
        reply = None
        for _ in range(50):
            if task.done():
                break
            reply = await asyncio.to_thread(_ask)
            if reply is not None:
                break
            await asyncio.sleep(0.05)
        assert reply is not None and reply[:2] == b"\x12\x34"
        await asyncio.sleep(0.2)
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    events = _read_events(tmp_path / "events.jsonl")
    assert any(ev["eventid"] == "cowriex.dns.query" for ev in events)
