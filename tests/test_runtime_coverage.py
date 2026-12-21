from __future__ import annotations

import asyncio
import sys
import time
from collections import deque
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import SecretStr

from cowriex import honeyfs_seed, sandbox, vfs_agent
from cowriex.config import (
    HoneypotSettings,
    LLMSettings,
    OutputSettings,
    Settings,
)
from cowriex.outputs import EventBus
from cowriex.protocols import http_trap, telnet_trap
from cowriex.sandbox import (
    DockerSandbox,
    DockerSDKSandbox,
    FirecrackerSandbox,
    GVisorSandbox,
    create_sandbox,
)
from cowriex.scoring import RiskScorer
from cowriex.sensor.limits import ConnectionLimiter
from cowriex.vfs import VirtualFileSystem
from cowriex.vfs_agent import VFSContext, VFSAgent, redact_secrets


def test_redact_secrets_patterns() -> None:
    text = (
        "password=abc token=xyz Authorization: Bearer abcdefghijklmnop "
        "AKIAIOSFODNN7EXAMPLE ASIAIOSFODNN7EXAMPLE sk-abcdefghijklmnopqrstuv "
        "ghp_abcdefghijklmnopqrstuv xoxb-1234567890-abcdef "
        "-----BEGIN RSA PRIVATE KEY-----secret-----END RSA PRIVATE KEY----- "
        "--password=hunter2 -p supersecret"
    )
    redacted = redact_secrets(text)
    for secret in [
        "abc",
        "xyz",
        "abcdefghijklmnop",
        "AKIAIOSFODNN7EXAMPLE",
        "ASIAIOSFODNN7EXAMPLE",
        "sk-abcdefghijklmnopqrstuv",
        "ghp_abcdefghijklmnopqrstuv",
        "xoxb-1234567890-abcdef",
        "secret",
        "hunter2",
        "supersecret",
    ]:
        assert secret not in redacted
    assert "REDACTED" in redacted


async def test_vfs_agent_routing_local_state_and_client(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vfs_agent.random, "uniform", lambda a, b: 0.0)

    async def run() -> None:
        settings = LLMSettings(api_key=SecretStr(""))
        agent = VFSAgent(settings, VFSContext("host-1", "Ubuntu 22.04"))
        assert await agent.run_command_with_mode("") == ("", "deterministic")

        assert await agent.run_command_with_mode("cd /etc") == ("", "deterministic")
        assert agent.context.cwd == "/etc"
        await agent.run_command_with_mode("cd ..")
        assert agent.context.cwd == "/"
        await agent.run_command_with_mode("cd /var/log")
        assert agent.context.cwd == "/var/log"
        await agent.run_command_with_mode("cd sub")
        assert agent.context.cwd == "/var/log/sub"
        await agent.run_command_with_mode("cd ~")
        assert agent.context.cwd == "~"
        await agent.run_command_with_mode("cd")
        assert agent.context.cwd == "~"
        await agent.run_command_with_mode("cd /a/b")
        await agent.run_command_with_mode("cd ..")
        assert agent.context.cwd == "/a"
        assert await agent.run_command_with_mode("export FOO=1") == ("", "deterministic")
        assert agent._handle_local_state("   ") is None

        assert agent._is_blocked_command("   ") is False
        assert agent._is_complex_or_binary("./exploit") is True
        assert agent._is_complex_or_binary("wget http://x/a.sh") is True
        assert agent._is_complex_or_binary("curl http://x") is True
        assert agent._is_complex_or_binary("bash -c x") is True
        assert agent._is_complex_or_binary("echo hi") is False
        for command in ("ps", "ps aux", "free", "df", "netstat -tulpn", "ss -lnt", "find / -name x", "history", "env"):
            assert agent._is_templated_command(command) is True

        blocked_settings = LLMSettings(
            api_key=SecretStr(""),
            response_policy_enabled=True,
            blocked_command_prefixes=["rm -rf", " Shutdown"],
        )
        blocked = VFSAgent(blocked_settings, VFSContext("h", "Ubuntu"))
        assert blocked._is_blocked_command("SHUTDOWN now") is True
        assert await blocked.run_command_with_mode("rm -rf /") == (
            "bash: command not found\n",
            "blocked",
        )

        templated_settings = LLMSettings(api_key=SecretStr(""), response_policy_enabled=True)
        templated = VFSAgent(templated_settings, VFSContext("h", "Ubuntu"))
        out, mode = await templated.run_command_with_mode("ps aux")
        assert mode == "templated"
        assert "PID" in out
        templated_settings.max_output_chars = 5
        templated_settings.response_template_max_lines = 1
        assert templated._bounded("abcdef\nsecond") == "abcde"

        assert agent._http_client is None
        client = agent._client
        assert agent._http_client is client
        await agent.close()
        assert agent._http_client is None
        await agent.close()
        await blocked.close()
        await templated.close()

    await run()


async def test_vfs_agent_sandbox_routing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vfs_agent.random, "uniform", lambda a, b: 0.0)

    async def run() -> None:
        calls: list[tuple[str, str]] = []
        results = ["sandbox output", "Sandbox error: boom"]

        class FakeSandbox:
            async def execute(self, command: str, cwd: str) -> tuple[int, str]:
                calls.append((command, cwd))
                return 0, results.pop(0)

        monkeypatch.setattr(vfs_agent, "create_sandbox", lambda: FakeSandbox())
        settings = LLMSettings(api_key=SecretStr(""), enable_sandbox=True)
        agent = VFSAgent(settings, VFSContext("h", "Ubuntu", cwd="/tmp"))
        out, mode = await agent.run_command_with_mode("wget http://x/a.sh")
        assert (out, mode) == ("sandbox output", "templated")
        assert calls == [("wget http://x/a.sh", "/tmp")]

        out, mode = await agent.run_command_with_mode("curl http://x")
        assert mode == "deterministic"
        assert out == "bash: curl: command not found\n"
        assert agent._sandbox_failed("Sandbox timeout exceeded.") is True
        assert agent._sandbox_failed("gVisor error") is True
        assert agent._sandbox_failed("Firecracker unavailable") is True
        assert agent._sandbox_failed("normal") is False
        await agent.close()

    await run()


async def test_vfs_agent_generation_budgets_and_mock_commands(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vfs_agent.random, "uniform", lambda a, b: 0.0)

    now = time.monotonic()
    monkeypatch.setattr(vfs_agent, "_GLOBAL_LLM_CALLS", deque([now - 4000.0]))
    assert vfs_agent._reserve_global_llm_call(1) is True
    assert len(vfs_agent._GLOBAL_LLM_CALLS) == 1
    assert vfs_agent._reserve_global_llm_call(0) is True
    monkeypatch.setattr(vfs_agent, "_GLOBAL_LLM_CALLS", deque([now]))
    assert vfs_agent._reserve_global_llm_call(1) is False

    async def run() -> None:
        ctx = VFSContext("srv-01", "Ubuntu 22.04")
        agent = VFSAgent(LLMSettings(api_key=SecretStr("")), ctx)
        out, mode = await agent._generate_llm("date")
        assert mode == "deterministic"
        assert "Mon May 25" in out
        assert (await agent._generate_llm("date"))[0] == out

        mock = VFSAgent(LLMSettings(api_key=SecretStr("k"), provider="mock"), ctx)
        assert "load average" in (await mock._generate_llm("uptime"))[0]
        deterministic = VFSAgent(
            LLMSettings(api_key=SecretStr("k"), deception_mode="deterministic"), ctx
        )
        assert await deterministic._generate_llm("whoami") == ("root\n", "deterministic")
        no_safe = VFSAgent(
            LLMSettings(
                api_key=SecretStr("k"),
                response_policy_enabled=True,
                llm_safe_fallback_enabled=False,
            ),
            ctx,
        )
        assert "uid=0" in (await no_safe._generate_llm("id"))[0]

        session_limited = VFSAgent(
            LLMSettings(api_key=SecretStr("k"), session_call_limit=1), ctx
        )
        session_limited._session_llm_calls = 1
        out, mode = await session_limited._generate_llm("hostname")
        assert (out, mode) == ("srv-01", "deterministic")
        assert session_limited._budget_logged is True
        session_limited._cache.clear()
        out, mode = await session_limited._generate_llm("pwd")
        assert (out, mode) == ("/root", "deterministic")

        monkeypatch.setattr(vfs_agent, "_GLOBAL_LLM_CALLS", deque([time.monotonic()]))
        global_limited = VFSAgent(
            LLMSettings(
                api_key=SecretStr("k"), session_call_limit=0, global_hourly_limit=1
            ),
            ctx,
        )
        assert (await global_limited._generate_llm("pwd")) == ("/root", "deterministic")
        assert global_limited._budget_logged is True
        global_limited._cache.clear()
        assert (await global_limited._generate_llm("hostname"))[1] == "deterministic"

        assert agent._mock_response("") == ""
        assert agent._mock_response("hostname") == "srv-01"
        assert agent._mock_response("whoami") == "root\n"
        assert agent._mock_response("pwd") == "/root"
        assert agent._mock_response("id").startswith("uid=0(root)")
        assert "Linux srv-01" in agent._mock_response("uname -a")
        ctx.cwd = "/etc"
        assert agent._mock_response("ls").startswith("hostname  hosts")
        assert agent._mock_response("pwd") == "/etc"
        ctx.cwd = "/root"
        assert "backup.tar.gz" in agent._mock_response("ls")
        assert "Mon May 25" in agent._mock_response("date")
        assert "up 42 days" in agent._mock_response("uptime")
        assert "PID" in agent._mock_response("ps")
        assert "Mem:" in agent._mock_response("free")
        assert "Filesystem" in agent._mock_response("df")
        assert agent._mock_response("cat /etc/passwd").startswith("root:x:0:0")
        assert "root:$6$" in agent._mock_response("cat /etc/shadow")
        assert agent._mock_response("head /etc/hostname") == "srv-01\n"
        assert "PRETTY_NAME" in agent._mock_response("cat /etc/os-release")
        assert "processor" in agent._mock_response("cat /proc/cpuinfo")
        assert "MemTotal" in agent._mock_response("cat /proc/meminfo")
        assert agent._mock_response("cat /missing") == "cat: /missing: No such file or directory\n"
        assert agent._mock_response("cat") == "cat: : No such file or directory\n"
        assert agent._mock_response("echo hello world") == "hello world\n"
        assert agent._mock_response("frobnicate") == "bash: frobnicate: command not found\n"

        agent._cache["old"] = (time.monotonic() - agent._cache_ttl_seconds - 1, "old")
        assert agent._get_cache("old") is None
        agent._max_cache_entries = 2
        agent._set_cache("a", "1")
        agent._set_cache("b", "2")
        agent._set_cache("c", "3")
        assert "a" not in agent._cache

        await agent.close()
        await mock.close()
        await deterministic.close()
        await no_safe.close()
        await session_limited.close()
        await global_limited.close()

    await run()


async def test_vfs_agent_http_and_litellm_providers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vfs_agent.random, "uniform", lambda a, b: 0.0)

    class FakeResponse:
        def __init__(self, data: object) -> None:
            self.data = data

        def raise_for_status(self) -> None:
            pass

        def json(self) -> object:
            return self.data

    class FakeClient:
        def __init__(self, handler) -> None:
            self.handler = handler
            self.calls: list[tuple[str, dict[str, object]]] = []

        async def post(self, url: str, **kwargs: object) -> FakeResponse:
            self.calls.append((url, kwargs))
            result = self.handler(url, kwargs)
            if isinstance(result, Exception):
                raise result
            return result

        async def aclose(self) -> None:
            pass

    async def run() -> None:
        ctx = VFSContext("srv", "Ubuntu 22.04")
        opencode_settings = LLMSettings(
            api_key=SecretStr("sk-test"),
            endpoint="https://opencode.ai/inference/go/openai/v1/chat/completions",
            model="openai/deepseek",
        )
        opencode = VFSAgent(opencode_settings, ctx)
        ok_client = FakeClient(
            lambda url, kw: FakeResponse(
                {"choices": [{"message": {"content": "llm answer"}}]}
            )
        )
        opencode._client = ok_client  # type: ignore[assignment]
        out, mode = await opencode.run_command_with_mode("cat /tmp/file")
        assert (out, mode) == ("llm answer", "llm")
        url, kwargs = ok_client.calls[0]
        assert url.endswith("/chat/completions")
        payload = kwargs["json"]
        assert payload["reasoning_effort"] == "none"
        headers = kwargs["headers"]
        assert headers["Authorization"] == "Bearer sk-test"
        assert headers["x-opencode-session"]

        failing_settings = LLMSettings(
            api_key=SecretStr("sk-test"),
            endpoint="https://api.example.com/v1/chat/completions",
        )
        failing = VFSAgent(failing_settings, ctx)
        fail_client = FakeClient(lambda url, kw: RuntimeError("provider down"))
        failing._client = fail_client  # type: ignore[assignment]
        out, mode = await failing._generate_llm("cat /nope")
        assert mode == "deterministic"
        assert out == "cat: /nope: No such file or directory\n"
        _, fail_kwargs = fail_client.calls[0]
        assert "x-opencode-session" not in fail_kwargs["headers"]
        assert "reasoning_effort" not in fail_kwargs["json"]

        gemini_settings = LLMSettings(
            api_key=SecretStr("gem-key"),
            provider="gemini",
            model="gemini-1.5-flash",
        )
        gemini = VFSAgent(gemini_settings, ctx)
        gemini_client = FakeClient(
            lambda url, kw: FakeResponse(
                {"candidates": [{"content": {"parts": [{"text": "gem "}, {"text": "out"}]}}]}
            )
        )
        gemini._client = gemini_client  # type: ignore[assignment]
        assert await gemini._generate_llm("uname") == ("gem out", "llm")
        gem_url, gem_kwargs = gemini_client.calls[0]
        assert "gemini-1.5-flash" in gem_url
        assert gem_kwargs["params"] == {"key": "gem-key"}
        assert VFSAgent._extract_gemini_text({}) == ""
        assert VFSAgent._extract_gemini_text({"candidates": []}) == ""
        assert VFSAgent._extract_gemini_text({"candidates": [{"content": {}}]}) == ""
        assert (
            VFSAgent._extract_gemini_text(
                {"candidates": [{"content": {"parts": [{"text": "a"}, {}]}}]}
            )
            == "a"
        )

        captured: list[dict[str, object]] = []

        async def fake_acompletion(**kwargs: object) -> SimpleNamespace:
            captured.append(kwargs)
            content = kwargs.get("content_override")
            if content is not None:
                return SimpleNamespace(
                    choices=[SimpleNamespace(message=SimpleNamespace(content=content))]
                )
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content="litellm out"))]
            )

        monkeypatch.setitem(sys.modules, "litellm", SimpleNamespace(acompletion=fake_acompletion))
        litellm_settings = LLMSettings(
            api_key=SecretStr("lite-key"),
            provider="groq",
            model="groq/llama",
            endpoint="https://opencode.ai/v1",
            fallback_models=["fallback/model"],
        )
        litellm_agent = VFSAgent(litellm_settings, ctx)
        assert await litellm_agent._generate_llm("echo hi") == ("litellm out", "llm")
        lite_kwargs = captured[0]
        assert lite_kwargs["api_key"] == "lite-key"
        assert lite_kwargs["api_base"] == "https://opencode.ai/v1"
        assert lite_kwargs["extra_headers"]["x-opencode-session"]  # type: ignore[index]
        assert lite_kwargs["extra_body"] == {"reasoning_effort": "none"}
        assert lite_kwargs["fallbacks"] == [{"model": "fallback/model"}]

        minimal = VFSAgent(
            LLMSettings(api_key=SecretStr("kind"), provider="litellm", model="groq/x"), ctx
        )
        assert await minimal._generate_llm("echo hi") == ("litellm out", "llm")
        minimal_kwargs = captured[1]
        assert "api_base" not in minimal_kwargs
        assert "fallbacks" not in minimal_kwargs
        assert "extra_headers" not in minimal_kwargs
        await opencode.close()
        await failing.close()
        await gemini.close()
        await litellm_agent.close()
        await minimal.close()

    await run()


async def test_sandbox_docker_and_gvisor_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeProc:
        def __init__(
            self,
            returncode: int = 0,
            output: bytes = b"",
            delay: float = 0.0,
            kill_raises: bool = False,
        ) -> None:
            self.returncode = returncode
            self.output = output
            self.delay = delay
            self.kill_raises = kill_raises
            self.killed = False

        async def communicate(self) -> tuple[bytes, bytes]:
            if self.delay:
                await asyncio.sleep(self.delay)
            return self.output, b""

        def kill(self) -> None:
            self.killed = True
            if self.kill_raises:
                raise OSError("kill failed")

    async def run() -> None:
        calls: list[tuple[str, ...]] = []

        async def fake_exec(*args: str, **kwargs: object) -> FakeProc:
            calls.append(args)
            return FakeProc(0, b"docker out\n")

        monkeypatch.setattr(sandbox.asyncio, "create_subprocess_exec", fake_exec)
        docker = DockerSandbox()
        assert await docker.execute("echo hi", "~/work") == (0, "docker out\n")
        assert calls[-1][0] == "docker"
        assert "-w" in calls[-1]
        assert calls[-1][calls[-1].index("-w") + 1] == "/root/work"
        assert await docker.execute("id", "/tmp") == (0, "docker out\n")
        assert calls[-1][calls[-1].index("-w") + 1] == "/tmp"

        docker.timeout = 0.01

        async def slow_exec(*args: str, **kwargs: object) -> FakeProc:
            return FakeProc(delay=1.0, kill_raises=True)

        monkeypatch.setattr(sandbox.asyncio, "create_subprocess_exec", slow_exec)
        assert await docker.execute("sleep 10", "/tmp") == (124, "Sandbox timeout exceeded.")

        async def broken_exec(*args: str, **kwargs: object) -> FakeProc:
            raise RuntimeError("docker missing")

        monkeypatch.setattr(sandbox.asyncio, "create_subprocess_exec", broken_exec)
        assert await docker.execute("id", "/tmp") == (1, "Sandbox error: docker missing")

        monkeypatch.setattr(
            sandbox.shutil, "which", lambda name: "/usr/bin/runsc" if name == "runsc" else None
        )
        gvisor = GVisorSandbox()
        assert gvisor._available is True
        monkeypatch.setattr(sandbox.asyncio, "create_subprocess_exec", fake_exec)
        assert await gvisor.execute("id", "/tmp") == (0, "docker out\n")

        gvisor.timeout = 0.01
        monkeypatch.setattr(sandbox.asyncio, "create_subprocess_exec", slow_exec)
        assert await gvisor.execute("sleep 10", "~/x") == (124, "gVisor sandbox timeout.")

        monkeypatch.setattr(sandbox.asyncio, "create_subprocess_exec", broken_exec)
        assert await gvisor.execute("id", "/tmp") == (1, "gVisor error: docker missing")

        monkeypatch.setattr(sandbox.shutil, "which", lambda name: None)
        unavailable = GVisorSandbox()
        assert await unavailable.execute("id", "/tmp") == (
            1,
            "gVisor (runsc) not installed. Install: https://gvisor.dev/docs/user_guide/install/",
        )

    await run()


async def test_sandbox_sdk_firecracker_and_factory(monkeypatch: pytest.MonkeyPatch) -> None:
    async def run() -> None:
        docker = DockerSDKSandbox()
        monkeypatch.setitem(sys.modules, "docker", None)

        async def fake_fallback(self, command: str, cwd: str) -> tuple[int, str]:
            return 0, f"fallback {self.timeout}"

        monkeypatch.setattr(DockerSandbox, "execute", fake_fallback)
        docker.timeout = 7.0
        assert await docker.execute("id", "/tmp") == (0, "fallback 7.0")

        class FakeContainer:
            def __init__(self, status: int, logs: bytes, delay: float = 0.0) -> None:
                self.status = status
                self._logs = logs
                self.delay = delay
                self.killed = False
                self.wait_timeout = None

            def wait(self, timeout: int | None = None) -> dict[str, int]:
                self.wait_timeout = timeout
                if self.delay:
                    time.sleep(self.delay)
                return {"StatusCode": self.status}

            def logs(self) -> bytes:
                return self._logs

            def kill(self) -> None:
                self.killed = True

        containers_created: list[FakeContainer] = []
        run_kwargs: list[dict[str, object]] = []
        from_env_calls = 0

        class FakeContainers:
            def run(self, image: str, **kwargs: object) -> FakeContainer:
                run_kwargs.append({"image": image, **kwargs})
                if image == "fail":
                    raise RuntimeError("daemon down")
                if image == "slow":
                    container = FakeContainer(0, b"", delay=0.2)
                else:
                    container = FakeContainer(3, b"logs out\n")
                containers_created.append(container)
                return container

        class FakeDockerClient:
            containers = FakeContainers()

        def fake_from_env() -> FakeDockerClient:
            nonlocal from_env_calls
            from_env_calls += 1
            return FakeDockerClient()

        monkeypatch.setitem(sys.modules, "docker", SimpleNamespace(from_env=fake_from_env))
        sdk = DockerSDKSandbox()
        assert await sdk.execute("echo hi", "~/work") == (3, "logs out\n")
        assert await sdk.execute("id", "/tmp") == (3, "logs out\n")
        assert from_env_calls == 1
        first = run_kwargs[0]
        assert first["image"] == "ubuntu:22.04"
        assert first["working_dir"] == "/root/work"
        assert first["network_mode"] == "none"
        assert first.get("remove") is True
        assert containers_created[0].wait_timeout == int(sdk.timeout)

        slow = DockerSDKSandbox(image="slow")
        slow.timeout = 0.02
        assert await slow.execute("sleep", "/tmp") == (124, "Sandbox timeout exceeded.")
        assert containers_created[-1].killed is True

        broken = DockerSDKSandbox(image="fail")
        assert await broken.execute("id", "/tmp") == (1, "Sandbox error: daemon down")

        monkeypatch.setattr(
            sandbox.shutil,
            "which",
            lambda name: f"/usr/bin/{name}" if name in ("firecracker", "firectl") else None,
        )
        firecracker = FirecrackerSandbox()
        assert firecracker._available is True
        assert await firecracker.execute("id", "/tmp") == (
            1,
            "Firecracker sandbox requires VM image setup. Use gVisor for now.",
        )
        monkeypatch.setattr(sandbox.shutil, "which", lambda name: None)
        assert await FirecrackerSandbox().execute("id", "/tmp") == (
            1,
            "Firecracker not installed. See: https://github.com/firecracker-microvm/firecracker",
        )

        monkeypatch.setattr(
            sandbox.shutil, "which", lambda name: "/usr/bin/runsc" if name == "runsc" else None
        )
        assert isinstance(create_sandbox("gvisor"), GVisorSandbox)
        monkeypatch.setattr(sandbox.shutil, "which", lambda name: None)
        assert isinstance(create_sandbox("gvisor"), DockerSandbox)
        assert isinstance(create_sandbox("firecracker"), FirecrackerSandbox)
        assert isinstance(create_sandbox("docker"), DockerSandbox)

    await run()


def test_telnet_helpers() -> None:
    assert telnet_trap._strip_telnet(b"\xff\xfb\x01hello\xff\xf0x\xff") == b"hellox"
    fs = VirtualFileSystem()
    assert telnet_trap._run_local_command("ls | head", fs, "h", "root") is None
    assert telnet_trap._run_local_command("nosuchcmd", fs, "h", "root") is None
    assert telnet_trap._run_local_command("cat /x", object(), "h", "root") is None
    assert telnet_trap._run_local_command("whoami", fs, "h", "alice") == "alice\n"


async def test_telnet_full_session_rate_limit_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    async def run() -> None:
        settings = Settings()
        bus = EventBus(OutputSettings(jsonl_enabled=False, console_enabled=False))
        scorer = RiskScorer()
        server = await telnet_trap.start_telnet_trap("127.0.0.1", 0, bus, scorer, settings)
        port = server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        await asyncio.wait_for(reader.readuntil(b"login: "), 5)
        writer.write(b"admin\n")
        await writer.drain()
        await asyncio.wait_for(reader.readuntil(b"Password: "), 5)
        writer.write(b"hunter2\n")
        await writer.drain()
        await asyncio.wait_for(reader.readuntil(b"$ "), 5)

        writer.write(b"\n")
        await writer.drain()
        await asyncio.wait_for(reader.readuntil(b"$ "), 5)

        writer.write(b"whoami\n")
        await writer.drain()
        assert b"admin" in await asyncio.wait_for(reader.readuntil(b"$ "), 5)

        writer.write(b"cat /root/.aws/credentials\n")
        await writer.drain()
        await asyncio.wait_for(reader.readuntil(b"$ "), 5)

        writer.write(b"nosuchcmd\n")
        await writer.drain()
        assert b"command not found" in await asyncio.wait_for(reader.readuntil(b"$ "), 5)

        writer.write(b"exit\n")
        await writer.drain()
        assert b"logout" in await asyncio.wait_for(reader.read(), 5)
        writer.close()
        await writer.wait_closed()
        server.close()
        await server.wait_closed()

        limited_settings = Settings(
            honeypot=HoneypotSettings(max_per_ip_per_minute=0, max_connections=10)
        )
        limited_server = await telnet_trap.start_telnet_trap(
            "127.0.0.1", 0, bus, RiskScorer(), limited_settings
        )
        limited_port = limited_server.sockets[0].getsockname()[1]
        reader2, writer2 = await asyncio.open_connection("127.0.0.1", limited_port)
        assert await asyncio.wait_for(reader2.read(), 5) == b""
        writer2.close()
        await writer2.wait_closed()
        limited_server.close()
        await limited_server.wait_closed()

        async def failing_emit(*args: object, **kwargs: object) -> None:
            raise RuntimeError("emit failed")

        monkeypatch.setattr(telnet_trap, "_emit", failing_emit)
        error_server = await telnet_trap.start_telnet_trap(
            "127.0.0.1", 0, bus, RiskScorer(), Settings()
        )
        error_port = error_server.sockets[0].getsockname()[1]
        reader3, writer3 = await asyncio.open_connection("127.0.0.1", error_port)
        assert await asyncio.wait_for(reader3.read(), 5) == b""
        writer3.close()
        await writer3.wait_closed()
        error_server.close()
        await error_server.wait_closed()

        monkeypatch.undo()
        original_close = telnet_trap.VFSAgent.close

        async def broken_close(self: object) -> None:
            raise RuntimeError("close failed")

        monkeypatch.setattr(telnet_trap.VFSAgent, "close", broken_close)
        close_server = await telnet_trap.start_telnet_trap(
            "127.0.0.1", 0, bus, RiskScorer(), Settings()
        )
        close_port = close_server.sockets[0].getsockname()[1]
        reader4, writer4 = await asyncio.open_connection("127.0.0.1", close_port)
        await asyncio.wait_for(reader4.readuntil(b"login: "), 5)
        writer4.write(b"admin\n")
        await writer4.drain()
        await asyncio.wait_for(reader4.readuntil(b"Password: "), 5)
        writer4.write(b"pass\n")
        await writer4.drain()
        await asyncio.wait_for(reader4.readuntil(b"$ "), 5)
        writer4.write(b"exit\n")
        await writer4.drain()
        await asyncio.wait_for(reader4.read(), 5)
        writer4.close()
        await writer4.wait_closed()
        close_server.close()
        await close_server.wait_closed()
        monkeypatch.setattr(telnet_trap.VFSAgent, "close", original_close)
        await bus.close()

    await run()


def test_honeyfs_seed_main_and_root_skip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    custom = VirtualFileSystem()
    custom.mkdir("/")
    custom.mkdir("/etc")
    custom.mkfile("/etc/x", b"x")
    monkeypatch.setattr(
        VirtualFileSystem,
        "generate_realistic_files",
        classmethod(lambda cls, profile="ubuntu-22.04": custom),
    )
    out = tmp_path / "seed"
    assert honeyfs_seed.seed_honeyfs(out) == 1
    assert (out / "etc" / "x").read_bytes() == b"x"

    out2 = tmp_path / "seed-main"
    monkeypatch.setattr(
        sys,
        "argv",
        ["honeyfs_seed.py", "--output", str(out2), "--profile", "alpine-3.18"],
    )
    honeyfs_seed.main()
    assert (out2 / "etc" / "x").exists()
    assert "[HoneyFS] Seeded" in capsys.readouterr().out

    out3 = tmp_path / "seed-exec"
    monkeypatch.setattr(sys, "argv", ["honeyfs_seed.py", "--output", str(out3)])
    source = Path(honeyfs_seed.__file__).read_text(encoding="utf-8")
    exec(compile(source, honeyfs_seed.__file__, "exec"), {"__name__": "__main__", "__file__": honeyfs_seed.__file__})
    assert (out3 / "etc" / "x").exists()


async def test_http_trap_timeout_and_incomplete_requests() -> None:
    async def run() -> None:
        bus = EventBus(OutputSettings(jsonl_enabled=False, console_enabled=False))
        scorer = RiskScorer()
        limiter = ConnectionLimiter(max_per_ip=0, max_total=10)
        server = await http_trap.start_http_trap("127.0.0.1", 0, bus, scorer, limiter=limiter)
        port = server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        response = await asyncio.wait_for(reader.read(), timeout=5)
        assert b"429 Too Many Requests" in response
        writer.close()
        await writer.wait_closed()
        server.close()
        await server.wait_closed()

        limiter2 = ConnectionLimiter(max_per_ip=10, max_total=10)
        server2 = await http_trap.start_http_trap("127.0.0.1", 0, bus, scorer, limiter=limiter2)
        port2 = server2.sockets[0].getsockname()[1]
        _, writer2 = await asyncio.open_connection("127.0.0.1", port2)
        writer2.write(b"GET /partial HTTP/1.1\r\nHost: x\r\n")
        await writer2.drain()
        writer2.close()
        await writer2.wait_closed()
        await asyncio.sleep(0.05)
        server2.close()
        await server2.wait_closed()

        limiter3 = ConnectionLimiter(max_per_ip=10, max_total=10)
        server3 = await http_trap.start_http_trap("127.0.0.1", 0, bus, scorer, limiter=limiter3)
        port3 = server3.sockets[0].getsockname()[1]
        _, writer3 = await asyncio.open_connection("127.0.0.1", port3)
        writer3.write(b"POST /partial HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nab")
        await writer3.drain()
        writer3.close()
        await writer3.wait_closed()
        await asyncio.sleep(0.05)
        server3.close()
        await server3.wait_closed()
        await bus.close()

    await run()
