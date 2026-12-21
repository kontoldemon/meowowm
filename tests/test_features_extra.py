from __future__ import annotations

import asyncio
import builtins
import json
import logging
import pickle
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from cowriex import geoip, hassh, outputs
from cowriex.analytics import (
    export_asciinema_cast,
    format_live_event_line,
    parse_tty_log,
    summarize_jsonl,
)
from cowriex.anomaly import CommandAnomalyDetector
from cowriex.cli import main
from cowriex.config import OutputSettings, SecretStr, load_settings, secret_to_str
from cowriex.honeyfs_seed import is_text_content, seed_honeyfs
from cowriex.outputs import EventBus
from cowriex.protocols import dns_trap, http_trap
from cowriex.scoring import RiskScorer
from cowriex.sensor.downloads import (
    detect_download_tool,
    extract_download_urls,
    save_captured_payload,
)
from cowriex.sensor.limits import ConnectionLimiter
from cowriex.sensor.tty import TTYLogger, detect_fuzz
from cowriex.vfs import VirtualFileSystem


async def test_eventbus_jsonl_rotation(tmp_path: Path) -> None:
    async def run() -> None:
        path = tmp_path / "events.jsonl"
        bus = EventBus(
            OutputSettings(
                jsonl_path=str(path),
                jsonl_max_bytes=180,
                jsonl_backup_count=2,
                console_enabled=False,
            )
        )
        for idx in range(8):
            await bus.emit({"eventid": "cowriex.command.input", "session": f"s{idx}", "risk_score": idx})
        assert path.exists()
        assert (tmp_path / "events.jsonl.1").exists()
        assert (tmp_path / "events.jsonl.2").exists()
        assert not (tmp_path / "events.jsonl.3").exists()
        for candidate in [path, tmp_path / "events.jsonl.1", tmp_path / "events.jsonl.2"]:
            for line in candidate.read_text(encoding="utf-8").splitlines():
                assert json.loads(line)["eventid"] == "cowriex.command.input"
        await bus.close()

    await run()


async def test_eventbus_jsonl_rotation_zero_backups_and_disabled(tmp_path: Path) -> None:
    async def run() -> None:
        path = tmp_path / "events.jsonl"
        bus = EventBus(
            OutputSettings(
                jsonl_path=str(path),
                jsonl_max_bytes=200,
                jsonl_backup_count=0,
                console_enabled=False,
            )
        )
        for idx in range(4):
            await bus.emit({"eventid": "cowriex.command.input", "risk_score": idx})
        assert len(path.read_text(encoding="utf-8").splitlines()) == 1
        assert not (tmp_path / "events.jsonl.1").exists()

        unlimited = tmp_path / "unlimited.jsonl"
        bus2 = EventBus(
            OutputSettings(jsonl_path=str(unlimited), jsonl_max_bytes=0, console_enabled=False)
        )
        for idx in range(4):
            await bus2.emit({"eventid": "cowriex.command.input", "risk_score": idx})
        assert len(unlimited.read_text(encoding="utf-8").splitlines()) == 4
        await bus.close()
        await bus2.close()

    await run()


async def test_eventbus_rotation_stat_error_is_swallowed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_path = tmp_path / "events.jsonl"

    class StatRaises:
        def exists(self) -> bool:
            return True

        def stat(self) -> object:
            raise OSError("stat failed")

        def open(self, *args: object, **kwargs: object):
            return real_path.open(*args, **kwargs)

    async def run() -> None:
        bus = EventBus(
            OutputSettings(jsonl_path=str(real_path), jsonl_max_bytes=100, console_enabled=False)
        )
        monkeypatch.setattr(bus, "_jsonl_path", StatRaises())
        await bus.emit({"eventid": "cowriex.command.input"})
        await bus.close()

    await run()
    assert json.loads(real_path.read_text(encoding="utf-8").strip())["eventid"] == "cowriex.command.input"


async def test_eventbus_console_syslog_webhook_and_close(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    class FakeSock:
        def __init__(self, fail: bool = False) -> None:
            self.fail = fail
            self.closed = False
            self.sent: list[tuple[bytes, tuple[str, int]]] = []

        def sendto(self, msg: bytes, addr: tuple[str, int]) -> None:
            if self.fail:
                raise OSError("syslog down")
            self.sent.append((msg, addr))

        def close(self) -> None:
            self.closed = True

    class FakeClient:
        instances: list[FakeClient] = []

        def __init__(self, timeout: float) -> None:
            self.timeout = timeout
            self.posts: list[tuple[str, dict[str, object]]] = []
            self.closed = False
            FakeClient.instances.append(self)

        async def post(self, url: str, json: dict[str, object]) -> None:
            self.posts.append((url, json))

        async def aclose(self) -> None:
            self.closed = True

    monkeypatch.setattr(outputs.httpx, "AsyncClient", FakeClient)

    async def run() -> None:
        settings = OutputSettings(
            jsonl_enabled=False,
            console_enabled=True,
            webhook_url="http://example.invalid/hook",
            webhook_min_risk=70,
            syslog_host="127.0.0.1",
        )
        bus = EventBus(settings)
        failing_sock = FakeSock(fail=True)
        assert bus._syslog_sock is not None
        bus._syslog_sock.close()
        bus._syslog_sock = failing_sock
        with caplog.at_level(logging.INFO, logger="cowriex.outputs"):
            await bus.emit(
                {
                    "eventid": "cowriex.command.input",
                    "session": "sess-1",
                    "src_ip": "1.2.3.4",
                    "risk_score": 90,
                    "input": "id",
                }
            )
        assert "risk=90" in caplog.text
        assert FakeClient.instances
        client = FakeClient.instances[0]
        assert client.timeout == 5.0
        assert len(client.posts) == 1
        assert client.posts[0][0] == "http://example.invalid/hook"

        good_sock = FakeSock()
        bus._syslog_sock = good_sock
        await bus.emit({"eventid": "cowriex.login.failed", "risk_score": 10})
        assert good_sock.sent
        assert good_sock.sent[0][0].startswith(b"<134>cowrie-x: ")
        assert len(client.posts) == 1

        await bus.close()
        assert client.closed
        assert good_sock.closed
        assert bus._http is None
        assert bus._syslog_sock is None
        await bus.close()

    await run()


async def test_eventbus_webhook_post_error_is_swallowed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class BrokenClient:
        def __init__(self) -> None:
            self.closed = False

        async def post(self, url: str, json: dict[str, object]) -> None:
            raise RuntimeError("network down")

        async def aclose(self) -> None:
            self.closed = True

    async def run() -> None:
        bus = EventBus(
            OutputSettings(
                jsonl_enabled=False,
                console_enabled=False,
                webhook_url="http://example.invalid/hook",
                webhook_min_risk=0,
            )
        )
        broken = BrokenClient()
        bus._http = broken  # type: ignore[assignment]
        await bus.emit({"eventid": "cowriex.command.input", "risk_score": 5})
        await bus.close()
        assert broken.closed

    await run()


def test_geoip_real_mmdb_fixture(monkeypatch: pytest.MonkeyPatch) -> None:
    fixture = Path(__file__).parent / "fixtures" / "geolite2-city-test.mmdb"
    monkeypatch.setattr(geoip, "_geoip_reader", None)
    monkeypatch.setattr(geoip, "_GEOIP_HTTP_ENABLED", False)
    monkeypatch.setattr(geoip, "_geoip_http_cache", {})

    data = geoip.enrich("8.8.8.8", str(fixture))
    assert data == {
        "country_code": "US",
        "country_name": "United States",
        "city": "Mountain View",
        "continent": "NA",
        "latitude": "37.386",
        "longitude": "-122.0838",
        "timezone": "America/Los_Angeles",
    }
    private = geoip.enrich("10.0.0.1", str(fixture))
    assert private["country_code"] == "PV"
    assert geoip.enrich("1.1.1.1", str(fixture))["country_code"] == "AU"

    cached_reader = geoip._geoip_reader
    assert cached_reader is not None
    assert geoip._get_reader() is cached_reader
    cached_reader.close()
    monkeypatch.setattr(geoip, "_geoip_reader", None)


def test_geoip_reader_import_error(monkeypatch: pytest.MonkeyPatch) -> None:
    real_import = builtins.__import__

    def fake_import(name: str, *args: object, **kwargs: object):
        if name == "geoip2.database":
            raise ImportError("geoip2 unavailable")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    monkeypatch.setattr(geoip, "_geoip_reader", None)
    monkeypatch.setattr(geoip, "_GEOIP_HTTP_ENABLED", False)
    assert geoip._get_reader("/nonexistent/GeoIP.mmdb") is None
    assert geoip.enrich("8.8.8.8", "/nonexistent/GeoIP.mmdb")["country_code"] == "XX"


def test_geoip_http_fallback_and_error_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    class RaisingReader:
        def city(self, ip: str):
            raise RuntimeError("mmdb failure")

    monkeypatch.setattr(geoip, "_geoip_reader", RaisingReader())
    monkeypatch.setattr(geoip, "_GEOIP_HTTP_ENABLED", False)
    monkeypatch.setattr(geoip, "_geoip_http_cache", {})
    assert geoip.enrich("8.8.8.8")["country_code"] == "XX"
    assert geoip.enrich("not-an-ip")["country_code"] == "XX"
    assert geoip._enrich_http("8.8.8.8") is None

    monkeypatch.setattr(geoip, "_GEOIP_HTTP_ENABLED", True)
    assert geoip._enrich_http("192.168.1.9") is None

    state: dict[str, object] = {"payload": {}, "calls": 0, "raise": False}

    class Resp:
        def __init__(self, body: bytes) -> None:
            self._body = body

        def __enter__(self) -> Resp:
            return self

        def __exit__(self, *args: object) -> bool:
            return False

        def read(self) -> bytes:
            return self._body

    def fake_urlopen(url: str, timeout: float = 2.5) -> Resp:
        state["calls"] = int(state["calls"]) + 1
        if state["raise"]:
            raise OSError("http down")
        return Resp(json.dumps(state["payload"]).encode("utf-8"))

    monkeypatch.setattr(geoip.urllib.request, "urlopen", fake_urlopen)
    state["payload"] = {
        "success": True,
        "country_code": "de",
        "country": "Germany",
        "city": "Berlin",
        "region": "Berlin",
        "continent_code": "EU",
        "latitude": 52.52,
        "longitude": 13.405,
        "timezone": {"id": "Europe/Berlin"},
        "connection": {"asn": 3320, "isp": "Deutsche Telekom", "org": "DTAG", "type": "business"},
    }
    enriched = geoip.enrich("9.9.9.9")
    assert enriched["country_code"] == "DE"
    assert enriched["city"] == "Berlin"
    assert enriched["timezone"] == "Europe/Berlin"
    assert enriched["asn"] == "3320"
    assert enriched["services"] == "business"
    assert state["calls"] == 1
    assert geoip.enrich("9.9.9.9")["country_code"] == "DE"
    assert state["calls"] == 1

    geoip._geoip_http_cache["4.2.2.2"] = (0.0, {"country_code": "XX"})
    assert geoip.enrich("4.2.2.2")["country_code"] == "DE"
    assert state["calls"] == 2

    state["payload"] = {"success": True, "country_code": "USA"}
    minimal = geoip.enrich("7.7.7.7")
    assert minimal["country_code"] == "XX"
    assert minimal["country_name"] == "Unknown"
    assert minimal["timezone"] == "UTC"

    state["payload"] = {"success": False}
    assert geoip.enrich("6.6.6.6")["country_code"] == "XX"

    state["raise"] = True
    assert geoip.enrich("5.5.5.5")["country_code"] == "XX"


def test_geoip_public_ip_helper() -> None:
    assert geoip.is_public_ip("8.8.8.8") is True
    assert geoip.is_public_ip("10.0.0.1") is False
    assert geoip.is_public_ip("127.0.0.1") is False
    assert geoip.is_public_ip("not-an-ip") is False


def test_vfs_paths_and_loaders(tmp_path: Path) -> None:
    vfs = VirtualFileSystem()
    assert vfs.resolve_path("//etc//passwd", "/") == "/etc/passwd"
    assert vfs.resolve_path("../../..", "/") == "/"
    vfs.mkdir("/etc")
    vfs.mkfile("/etc/passwd", b"root:x:0:0::/root:/bin/bash\n")
    assert vfs.isdir("/etc") is True
    assert vfs.isdir("/missing") is False
    assert vfs.isfile("/etc/passwd") is True
    assert vfs.isfile("/etc") is False
    assert vfs.listdir("/") == ["etc"]

    pickle_path = tmp_path / "fs.pickle"
    with pickle_path.open("wb") as fh:
        pickle.dump({"/etc": {"type": "dir", "content": None}}, fh)
    loaded = VirtualFileSystem.from_pickle(str(pickle_path))
    assert loaded.isdir("/etc")
    non_dict = tmp_path / "list.pickle"
    with non_dict.open("wb") as fh:
        pickle.dump([1, 2, 3], fh)
    assert VirtualFileSystem.from_pickle(str(non_dict))._entries == {}

    honey = tmp_path / "honeyfs"
    (honey / "etc" / "ssh").mkdir(parents=True)
    (honey / "etc" / "hostname").write_bytes(b"prod-node\n")
    (honey / "etc" / "ssh" / "sshd_config").write_bytes(b"Port 22\n")
    from_honey = VirtualFileSystem.from_honeyfs(str(honey))
    assert from_honey.isdir("/etc/ssh")
    assert from_honey.file_contents("/etc/hostname") == b"prod-node\n"
    assert VirtualFileSystem.from_honeyfs(str(tmp_path / "missing"))._entries == {}


def test_vfs_realistic_files_without_faker(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "faker", None)
    vfs = VirtualFileSystem.generate_realistic_files()
    assert vfs.isfile("/etc/passwd")
    assert vfs.isfile("/root/.aws/credentials")
    assert vfs.isfile("/var/log/auth.log")
    assert vfs.isfile("/etc/hostname")
    assert vfs.file_contents("/etc/hostname") == b"corp-prod-srv-01\n"


def test_hassh_normalization_fallback_and_inference(monkeypatch: pytest.MonkeyPatch) -> None:
    assert hassh.normalize_algorithm_list(None) == []
    assert hassh.normalize_algorithm_list(b"a, b,,c") == ["a", "b", "c"]
    assert hassh.normalize_algorithm_list(["aes128-ctr", b"aes256-ctr", "", "  "] ) == [
        "aes128-ctr",
        "aes256-ctr",
    ]
    digest, algorithms = hassh.fallback_hassh_from_version("", "")
    assert algorithms == "client:unknown-client;server:unknown-server;unknown;none"
    assert len(digest) == 32
    named_digest, named_algorithms = hassh.fallback_hassh_from_version("libssh_1", "OpenSSH")
    assert "libssh_1" in named_algorithms

    assert hassh.is_synthetic_hassh(None) is True
    assert hassh.is_synthetic_hassh("unknown-kex") is True
    assert hassh.is_synthetic_hassh("client:foo") is True
    assert hassh.is_synthetic_hassh("abc", "client:x") is True
    assert hassh.is_synthetic_hassh("abc", "unknown-kex;foo") is True
    assert hassh.is_synthetic_hassh("abc", "normal;algs") is False

    md5, sha256, algs = hassh.calculate_hassh_sha256(
        "diffie-hellman-group14-sha1",
        b"aes128-ctr",
        ["hmac-sha2-256"],
        "none",
    )
    assert md5 == hassh.calculate_hassh(
        "diffie-hellman-group14-sha1", b"aes128-ctr", ["hmac-sha2-256"], "none"
    )[0]
    assert len(sha256) == 64
    assert algs == "diffie-hellman-group14-sha1;aes128-ctr;hmac-sha2-256;none"

    known = "8ba2faa57b1f0332fa12cc96bdf3e1be"
    assert hassh.infer_client_software("", known) == "Dropbear SSH (Mirai variant)"
    assert hassh.infer_client_software("SSH-2.0-Paramiko_3.4", "0" * 32) == "Paramiko"
    assert hassh.infer_client_software("libssh_0.9") == "libssh"
    assert hassh.infer_client_software("libssh2_1.11") == "libssh2"
    assert hassh.infer_client_software("Dropbear_2022") == "Dropbear SSH"
    assert hassh.infer_client_software("OpenSSH_9.6") == "OpenSSH"
    assert hassh.infer_client_software("PuTTY_Release_0.78") == "PuTTY"
    assert hassh.infer_client_software("SSH-2.0-Go") == "Go crypto/ssh"
    assert hassh.infer_client_software("CustomSSH-1.0") == "CustomSSH-1.0"
    assert hassh.infer_client_software("") == "unknown"
    assert hassh.infer_client_software("   ", "0" * 32) == "unknown"


def test_hassh_dna_lookup_and_eviction() -> None:
    dna = hassh.HASSHDNA(max_seen=1)
    assert dna.lookup("does-not-exist")["threat_level"] == "unknown"
    dna.record_sighting("h1", "1.1.1.1")
    dna.record_sighting("h1", "1.1.1.2")
    assert dna.get_stats("h1")["count"] == 2
    dna.record_sighting("h2", "2.2.2.2")
    assert dna.get_stats("h1") == {}
    assert dna.get_stats("h2")["count"] == 1
    assert hassh.hassh_action_applies("monitor", 80, {"threat_level": "critical"}) is False
    assert hassh.hassh_action_applies("drop", 100, {"threat_level": "critical"}) is True
    assert hassh.hassh_action_applies("drop", 80, {"threat_level": "unknown"}) is False


def test_tty_logger_sync_fallback_and_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    blocked = tmp_path / "blocked"
    blocked.write_text("file")
    broken = TTYLogger("sess-broken", log_dir=blocked)
    assert broken._dir is None
    broken.record(b"data")
    broken.save()

    logger = TTYLogger("sess-1", log_dir=tmp_path)
    logger.record_input("ls\n")
    logger.record_output(b"file.txt\n")
    assert b"IN: ls\n" in logger._log[0][1]
    logger.save()
    log_dir = tmp_path / "sess-1"
    assert (log_dir / "tty.log").read_text(encoding="utf-8").startswith("[")
    assert (log_dir / "tty.raw").read_bytes() == b"IN: ls\nOUT: file.txt\n"

    failing = TTYLogger("sess-fail", log_dir=tmp_path)
    monkeypatch.setattr(failing, "_dir", tmp_path / "missing-dir")
    failing.save()

    assert detect_fuzz(b"a" * 70000, "1.2.3.4") is True
    assert detect_fuzz(b"\x00" * 120, "1.2.3.4") is True
    assert detect_fuzz(b"normal", "1.2.3.4") is False


async def test_tty_logger_save_async_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    blocked = tmp_path / "blocked-async"
    blocked.write_text("file")
    broken = TTYLogger("sess-broken", log_dir=blocked)
    await broken.save_async()

    failing = TTYLogger("sess-fail", log_dir=tmp_path)
    monkeypatch.setattr(failing, "_dir", tmp_path / "missing-dir")
    await failing.save_async()

    no_aio = TTYLogger("sess-no-aio", log_dir=tmp_path)
    monkeypatch.setattr(no_aio, "_dir", tmp_path / "missing-dir-2")
    monkeypatch.setitem(sys.modules, "aiofiles", None)
    await no_aio.save_async()

    fallback_ok = TTYLogger("sess-fallback", log_dir=tmp_path)
    fallback_ok.record(b"payload")
    await fallback_ok.save_async()
    assert (tmp_path / "sess-fallback" / "tty.raw").read_bytes() == b"payload"


def test_connection_limiter_eviction_and_global_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [0.0]
    monkeypatch.setattr("cowriex.sensor.limits.time.monotonic", lambda: now[0])

    limiter = ConnectionLimiter(max_per_ip=1, max_total=10, max_entries=2)
    assert limiter.acquire_nowait("1.1.1.1") is True
    assert limiter.acquire_nowait("1.1.1.1") is False
    now[0] = 1.0
    assert limiter.acquire_nowait("2.2.2.2") is True
    limiter._ips["empty"] = []
    now[0] = 2.0
    assert limiter.acquire_nowait("3.3.3.3") is True
    assert "1.1.1.1" not in limiter._ips
    assert "3.3.3.3" in limiter._ips

    capped = ConnectionLimiter(max_per_ip=5, max_total=1)
    assert capped.acquire_nowait("9.9.9.9") is True
    assert capped.acquire_nowait("8.8.8.8") is False
    assert capped.total == 1
    capped.release_nowait("8.8.8.8")
    assert capped.total == 0
    capped.release_nowait("8.8.8.8")
    assert capped.total == 0


def test_download_helpers(tmp_path: Path) -> None:
    assert extract_download_urls("") == []
    urls = extract_download_urls(
        "wget http://example.com/a.sh; curl -O https://example.com/a.sh, tftp://x/b"
    )
    assert urls == ["http://example.com/a.sh", "https://example.com/a.sh", "tftp://x/b"]
    assert detect_download_tool("") == "unknown"
    assert detect_download_tool("WGET http://x") == "wget"
    assert detect_download_tool("curl -s http://x") == "curl"
    assert detect_download_tool("busybox sh") == "busybox"

    payload = b"collected"
    saved = save_captured_payload(payload, tmp_path, filename="", max_bytes=5)
    assert saved["size"] == 5
    assert Path(saved["outfile"]).read_bytes() == b"colle"
    again = save_captured_payload(payload, tmp_path, filename="x.sh", max_bytes=5)
    assert again["sha256"] == saved["sha256"]
    assert again["filename"] == "x.sh"


def test_anomaly_detector_branches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert is_text_content(b"hello") is True
    assert is_text_content(b"\xff\xfe\x00") is False
    seeded = tmp_path / "honey-out"
    seeded.mkdir()
    (seeded / "etc").mkdir()
    (seeded / "etc" / "old").write_text("old")
    count = seed_honeyfs(seeded, "ubuntu-22.04")
    assert count > 0
    assert not (seeded / "etc" / "old").exists()

    det = CommandAnomalyDetector()
    det.save()
    det.load()
    state_file = tmp_path / "state.json"
    state_file.write_text("not-json", encoding="utf-8")
    det.load(str(state_file))
    state_file.write_text("[]", encoding="utf-8")
    det.load(str(state_file))
    state_file.write_text('{"total_commands": "bad"}', encoding="utf-8")
    det.load(str(state_file))
    assert det.stats["total_commands_analyzed"] == 0
    state_file.write_text(
        json.dumps({"total_commands": 7, "feature_names": ["length", "has_curl"]}),
        encoding="utf-8",
    )
    det.load(str(state_file))
    assert det.stats["total_commands_analyzed"] == 7
    assert det._feature_names == ["length", "has_curl"]

    real_import = builtins.__import__

    def no_sklearn(name: str, *args: object, **kwargs: object):
        if name == "sklearn.ensemble":
            raise ImportError("no sklearn")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_sklearn)
    det._ensure_model()
    assert det._model is None
    det.train()

    fake_numpy = SimpleNamespace(array=lambda rows: rows)
    monkeypatch.setitem(sys.modules, "numpy", fake_numpy)
    fake_model = SimpleNamespace(
        fit=lambda x: None,
        predict=lambda x: [-1],
    )
    det._sklearn_checked = True
    det._model = fake_model
    det.train()
    assert det._model_ready is False
    for idx in range(10):
        det._recent_commands.append(f"cmd {idx}")
    scores = det.score("wget http://x/a.sh | sh")
    assert scores["ml_anomaly"] is True
    assert scores["ml_score"] == 100.0

    fake_model.predict = lambda x: [1]
    normal = det.score("ls -la")
    assert normal["ml_anomaly"] is False
    assert normal["ml_score"] == 0.0

    def explode(x: object) -> object:
        raise RuntimeError("predict failed")

    fake_model.predict = explode
    assert det.score("ls")["ml_anomaly"] is False

    def explode_array(rows: object) -> object:
        raise RuntimeError("train failed")

    monkeypatch.setitem(sys.modules, "numpy", SimpleNamespace(array=explode_array))
    det.train()

    saved_path = tmp_path / "auto-state.json"
    auto = CommandAnomalyDetector(state_path=saved_path)
    auto._sklearn_checked = True
    for idx in range(10):
        auto.score(f"ls {idx}")
    assert saved_path.exists()
    assert CommandAnomalyDetector(state_path=saved_path).stats["total_commands_analyzed"] == 10

    trainable = CommandAnomalyDetector()
    trainable._sklearn_checked = True
    trainable._model = SimpleNamespace(fit=lambda x: None)
    monkeypatch.setitem(sys.modules, "numpy", SimpleNamespace(array=lambda rows: rows))
    for idx in range(10):
        trainable._recent_commands.append(f"echo {idx}")
    trainable.train()
    assert trainable._model_ready is True


def test_config_helpers_and_env_overrides(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert secret_to_str(None) == ""
    assert secret_to_str(SecretStr("shh")) == "shh"
    assert secret_to_str("plain") == "plain"
    bad_yaml = tmp_path / "list.yaml"
    bad_yaml.write_text("- one\n- two\n", encoding="utf-8")
    settings = load_settings(bad_yaml)
    assert settings.honeypot.ssh_port == 2222
    empty_yaml = tmp_path / "empty.yaml"
    empty_yaml.write_text("", encoding="utf-8")
    assert load_settings(empty_yaml).honeypot.ssh_port == 2222
    monkeypatch.setenv("LLM_API_KEY", "sk-test")
    monkeypatch.setenv("COWRIEX_SSH_PORT", "2299")
    overridden = load_settings(None)
    assert secret_to_str(overridden.llm.api_key) == "sk-test"
    assert overridden.honeypot.ssh_port == 2299


def test_analytics_edge_cases(tmp_path: Path) -> None:
    empty = summarize_jsonl(tmp_path / "missing.jsonl")
    assert empty["total_events"] == 0

    log = tmp_path / "events.jsonl"
    log.write_text(
        "\n".join(
            [
                "",
                "not-json",
                json.dumps(
                    {
                        "eventid": "cowriex.login.success",
                        "session": "s1",
                        "src_ip": "1.2.3.4",
                        "username": "root",
                        "password": "toor",
                        "hassh": "abc",
                        "risk_score": 80,
                        "mitre_techniques": ["T1078", ""],
                    }
                ),
                json.dumps(
                    {
                        "eventid": "cowriex.command.input",
                        "session": "s1",
                        "src_ip": "1.2.3.4",
                        "input": "wget http://x/a.sh",
                        "url": "http://x/a.sh",
                        "risk_score": 40,
                    }
                ),
            ]
        ),
        encoding="utf-8",
    )
    summary = summarize_jsonl(log)
    assert summary["total_events"] == 2
    assert summary["high_risk_sessions"] == 1
    assert summary["max_risk_score"] == 80

    tty = tmp_path / "tty.log"
    tty.write_text("[1.000] OUT: one\nmalformed\n[2.500] IN: ls\n", encoding="utf-8")
    entries = parse_tty_log(tty)
    assert entries == [(0.0, "OUT: one"), (1.5, "IN: ls")]
    cast = export_asciinema_cast(tty, tmp_path / "out.cast")
    lines = cast.read_text(encoding="utf-8").splitlines()
    assert json.loads(lines[0])["version"] == 2
    assert json.loads(lines[1])[:2] == [0.0, "o"]

    variants = [
        {"eventid": "cowriex.honeytoken.access", "risk_score": 10},
        {"eventid": "cowriex.session.file_download", "risk_score": 40, "filename": "a.sh"},
        {"eventid": "cowriex.login.failed", "risk_score": 35, "username": "root"},
        {"eventid": "cowriex.login.success", "risk_score": 20, "username": "root"},
        {"eventid": "cowriex.client.kex", "risk_score": 5, "hassh": "abc"},
        {"eventid": "cowriex.command.input", "risk_score": 10, "input": "id", "mitre_techniques": ["T1059"]},
        {"eventid": "cowriex.command.input", "risk_score": 75, "reason": "high"},
        {"eventid": "cowriex.other", "risk_score": 60, "url": "http://x"},
    ]
    rendered = [format_live_event_line(ev, use_color=True) for ev in variants]
    assert all("\033[" in line for line in rendered)
    assert "T1059" in rendered[5]
    assert format_live_event_line({"eventid": "x", "risk_score": 0}, use_color=False).startswith("[x]")
    assert "risk=70/100" in format_live_event_line({"risk_score": 70}, use_color=False)


def test_cli_replay_stats_and_watch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    missing = str(tmp_path / "missing.log")
    assert main(["replay", missing]) == 1
    assert main(["watch", missing]) == 1

    tty = tmp_path / "tty.log"
    tty.write_text("[10.000] OUT: hello\n[10.200] IN: ls\n", encoding="utf-8")
    sleeps: list[float] = []
    monkeypatch.setattr("cowriex.cli.time.sleep", lambda s: sleeps.append(s))
    assert main(["replay", str(tty), "--timed", "--speed", "2"]) == 0
    assert sleeps == pytest.approx([0.1])
    assert "hello" in capsys.readouterr().out
    assert main(["replay", str(tty)]) == 0
    assert "IN: ls" in capsys.readouterr().out
    cast = tmp_path / "s.cast"
    assert main(["replay", str(tty), "--asciinema", str(cast)]) == 0
    assert cast.exists()

    events = tmp_path / "events.jsonl"
    events.write_text(
        "\n".join(
            [
                "not-json",
                "",
                json.dumps({"eventid": "cowriex.command.input", "risk_score": 85, "input": "id"}),
                json.dumps({"eventid": "cowriex.command.input", "risk_score": 10, "input": "ls"}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    assert main(["stats", str(events)]) == 0
    out = capsys.readouterr().out
    assert "Cowrie-X Log Summary" in out
    assert main(["stats", str(events), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["total_events"] == 2
    assert main(["watch", str(events), "--once", "--tail", "10", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "risk=85/100" in out and "risk=10/100" in out
    assert main(["watch", str(events), "--once", "--min-risk", "50", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "risk=85/100" in out and "risk=10/100" not in out
    assert main(["watch", str(events), "--once", "--min-risk", "90", "--no-color"]) == 0
    assert capsys.readouterr().out == ""


def test_cli_watch_follow_loop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    events = tmp_path / "events.jsonl"
    events.write_text(
        json.dumps({"eventid": "cowriex.command.input", "risk_score": 10, "input": "ls"}) + "\n",
        encoding="utf-8",
    )
    steps = [
        "\n",
        "bad-json\n",
        json.dumps({"eventid": "cowriex.command.input", "risk_score": 90, "input": "cat /etc/shadow"}) + "\n",
    ]

    def fake_sleep(_: float) -> None:
        if steps:
            with events.open("a", encoding="utf-8") as fh:
                fh.write(steps.pop(0))
            return
        raise KeyboardInterrupt

    monkeypatch.setattr("cowriex.cli.time.sleep", fake_sleep)
    assert main(["watch", str(events), "--no-color"]) == 0
    assert "cat /etc/shadow" in capsys.readouterr().out


def test_cli_run_init_config_version_and_module(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    captured: dict[str, object] = {}

    def fake_run(settings: object) -> object:
        captured["settings"] = settings
        return object()

    monkeypatch.setattr("cowriex.cli.run_forever", fake_run)
    monkeypatch.setattr("cowriex.cli.asyncio.run", lambda coro: None)
    assert main(["run", "--host", "127.0.0.1", "--port", "2299", "-v"]) == 0
    settings = captured["settings"]
    assert settings.honeypot.listen_host == "127.0.0.1"
    assert settings.honeypot.ssh_port == 2299

    def fake_interrupt(coro: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr("cowriex.cli.asyncio.run", fake_interrupt)
    assert main(["run"]) == 0
    assert "Cowrie-X stopped." in capsys.readouterr().out

    cfg = tmp_path / "configs" / "cowrie-x.yaml"
    assert main(["init-config", "-o", str(cfg)]) == 0
    assert cfg.exists()
    assert main(["init-config", "-o", str(cfg)]) == 1
    assert main(["init-config", "-o", str(cfg), "--force"]) == 0
    assert main(["version"]) == 0
    assert "cowrie-x" in capsys.readouterr().out

    import cowriex.cli as cli_mod

    monkeypatch.setattr(sys, "argv", ["cowrie-x", "version"])
    source = Path(cli_mod.__file__).read_text(encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        exec(compile(source, cli_mod.__file__, "exec"), {"__name__": "__main__", "__package__": "cowriex"})
    assert exc.value.code == 0


async def test_http_trap_parse_and_rate_limit() -> None:
    method, path, headers, body = http_trap._parse_http_request(
        b"POST /admin?x=1 HTTP/1.1\r\nHost: example\r\nBadHeader\r\nContent-Length: 4\r\n\r\nbody"
    )
    assert method == "POST"
    assert path == "/admin?x=1"
    assert headers == {"host": "example", "content-length": "4"}
    assert body == "body"
    method, path, headers, body = http_trap._parse_http_request(b"")
    assert (method, path, headers, body) == ("GET", "/", {}, "")

    async def run() -> None:
        bus = EventBus(OutputSettings(jsonl_enabled=False, console_enabled=False))
        scorer = RiskScorer()
        limiter = ConnectionLimiter(max_per_ip=0, max_total=10)
        server = await http_trap.start_http_trap("127.0.0.1", 0, bus, scorer, limiter=limiter)
        port = server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        await writer.drain()
        response = await asyncio.wait_for(reader.read(), timeout=5)
        assert b"429 Too Many Requests" in response
        writer.close()
        await writer.wait_closed()
        server.close()
        await server.wait_closed()
        await bus.close()

        limiter2 = ConnectionLimiter(max_per_ip=10, max_total=10)
        bus2 = EventBus(OutputSettings(jsonl_enabled=False, console_enabled=False))
        server2 = await http_trap.start_http_trap("127.0.0.1", 0, bus2, scorer, limiter=limiter2)
        port2 = server2.sockets[0].getsockname()[1]
        reader2, writer2 = await asyncio.open_connection("127.0.0.1", port2)
        writer2.write(b"POST /nope HTTP/1.1\r\nHost: x\r\nContent-Length: bad\r\n\r\n")
        await writer2.drain()
        response2 = await asyncio.wait_for(reader2.read(), timeout=5)
        assert b"404 Not Found" in response2
        writer2.close()
        await writer2.wait_closed()
        server2.close()
        await server2.wait_closed()
        await bus2.close()

    await run()


async def test_dns_trap_parsing_and_protocol_branches() -> None:
    assert dns_trap._parse_qname(b"short") == ("", 12)
    assert dns_trap._parse_qname(b"\x00" * 12 + b"\x40" + b"x" * 70)[0] == ""
    question = b"\x07example\x03com\x00" + b"\x00\x01\x00\x01"
    packet = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + question
    qname, qend, qtype = dns_trap._parse_question(packet)
    assert (qname, qtype) == ("example.com", 1)
    assert qend == 12 + len(question)
    a_response = dns_trap._build_response(packet, qend, "10.0.0.4", qtype=1)
    assert a_response.endswith(b"\xc0\x0c" + b"\x00\x01" + b"\x00\x01" + b"\x00\x00\x00\x3c" + b"\x00\x04" + b"\x0a\x00\x00\x04")
    aaaa_response = dns_trap._build_response(packet, qend, "10.0.0.4", qtype=28)
    assert aaaa_response[6:8] == b"\x00\x00"
    assert dns_trap._build_a_response(packet, qend) == a_response

    class FakeTransport:
        def sendto(self, data: bytes, addr: object) -> None:
            raise OSError("send failed")

    async def run() -> None:
        bus = EventBus(OutputSettings(jsonl_enabled=False, console_enabled=False))
        scorer = RiskScorer()
        proto = dns_trap._DNSTrapProtocol(bus, scorer)
        proto.connection_made(FakeTransport())  # type: ignore[arg-type]
        proto.datagram_received(packet, ("1.2.3.4", 5555))
        proto.datagram_received(b"short", ("1.2.3.4", 5555))
        await asyncio.sleep(0)
        await bus.close()

        limiter = ConnectionLimiter(max_per_ip=0, max_total=10)
        proto2 = dns_trap._DNSTrapProtocol(bus, scorer, limiter=limiter)
        proto2.datagram_received(packet, ("1.2.3.4", 5555))

    await run()
