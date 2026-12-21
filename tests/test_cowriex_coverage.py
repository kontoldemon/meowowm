"""Comprehensive coverage tests for Cowrie-X commands, fingerprint fallbacks, SFTP browsing, and sandboxes."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import asyncssh
import pytest

from cowriex.commands import CommandAdapter
from cowriex.commands.base import commands as cmd_registry
from cowriex.config import Settings
from cowriex.sandbox import (
    DockerSandbox,
    DockerSDKSandbox,
    FirecrackerSandbox,
    GVisorSandbox,
    create_sandbox,
)
from cowriex.sensor.fingerprint import _decode_alg_list, _split_algorithms, extract_hassh
from cowriex.server import start_server
from cowriex.vfs import VirtualFileSystem


def test_all_registered_commands_smoke() -> None:
    """Exercise every command in commands/base.py with realistic flags/args."""
    vfs = VirtualFileSystem.for_deception("full", seed_canary_keys=True)
    adapter = CommandAdapter(fs=vfs, hostname="prod-node-01", username="root")

    sample_invocations = [
        "id",
        "who",
        "w",
        "whoami",
        "groups",
        "echo -n hello",
        "echo world",
        "printf hi",
        "hostname",
        "hostnamectl",
        "pwd",
        "uname -a",
        "uname -r",
        "uptime",
        "free -m",
        "df -h",
        "du -sh /etc",
        "ls -la /root",
        "ls /etc",
        "cat /etc/passwd",
        "head -n 3 /etc/passwd",
        "tail -n 3 /etc/passwd",
        "wc -l /etc/passwd",
        "grep root /etc/passwd",
        "find /etc",
        "locate passwd",
        "which ls",
        "mkdir /tmp/testdir",
        "cp /etc/hostname /tmp/testdir/h",
        "mv /tmp/testdir/h /tmp/testdir/h2",
        "chmod 755 /tmp/testdir/h2",
        "chown root:root /tmp/testdir/h2",
        "rm /tmp/testdir/h2",
        "env",
        "printenv PATH",
        "history",
        "ps aux",
        "top",
        "lscpu",
        "lsblk",
        "dmesg",
        "ifconfig",
        "ip addr",
        "ip route",
        "netstat -tulnp",
        "ss -tulnp",
        "iptables -L",
        "crontab -l",
        "systemctl status ssh",
        "service ssh status",
        "docker ps",
        "kubectl get pods",
        "apt update",
        "apt-get install curl",
        "yum update",
        "git status",
        "gcc --version",
        "python --version",
        "python3 -c 'print(1)'",
        "perl -v",
        "php -v",
        "ping -c 1 8.8.8.8",
        "dig example.com",
        "nslookup example.com",
        "curl http://example.com",
        "wget http://example.com/a.sh",
        "tftp 10.0.0.1",
        "ftpget 10.0.0.1 a",
        "scp a b",
        "ssh root@10.0.0.2",
        "nc -h",
        "sudo id",
        "passwd",
        "useradd test",
        "adduser test",
        "last",
        "lastlog",
        "finger",
        "issue",
        "issue.net",
        "tar -tf a.tar",
        "gzip -h",
        "dd if=/dev/zero of=/tmp/z count=1",
        "base64 /etc/hostname",
        "sort /etc/hostname",
        "uniq /etc/hostname",
        "cut -d: -f1 /etc/passwd",
        "tr a-z A-Z",
        "awk '{print $1}' /etc/hostname",
        "sed 's/root/admin/' /etc/hostname",
        "tee /tmp/t",
        "sleep 0",
        "clear",
        "help",
        "man ls",
        "sh -c id",
        "bash -c id",
        "yes",
    ]
    for cmd in sample_invocations:
        base_name = cmd.split()[0]
        if base_name in cmd_registry:
            out = adapter.run(cmd)
            assert isinstance(out, str)


def test_fingerprint_helper_and_fallback_branches() -> None:
    assert _split_algorithms(None) == []
    assert _split_algorithms(b"a, b") == ["a", "b"]
    assert _split_algorithms(["x", "y"]) == ["x", "y"]
    assert _split_algorithms(123) == ["123"]
    assert _decode_alg_list([b"curve25519-sha256", "aes128-ctr"]) == ["curve25519-sha256", "aes128-ctr"]

    class FakeConnExtra:
        def __init__(self, mapping: dict[str, Any], kex_alg: bytes = b"") -> None:
            self._m = mapping
            if kex_alg:
                self._kex = type("K", (), {"algorithm": kex_alg})()

        def get_extra_info(self, name: str, default: Any = None) -> Any:
            return self._m.get(name, default)

    # Branch 1: extra_info kex_algs present
    h1, a1 = extract_hassh(
        FakeConnExtra(
            {
                "kex_algs": "curve25519-sha256",
                "enc_algs": "chacha20-poly1305@openssh.com",
                "mac_algs": "hmac-sha2-256",
                "cmp_algs": "none",
            }
        )  # type: ignore[arg-type]
    )
    assert h1 and len(h1) == 32 and a1

    # Branch 2: negotiated cipher fallback
    h2, _ = extract_hassh(
        FakeConnExtra({"recv_cipher": "aes256-gcm@openssh.com"}, kex_alg=b"sntrup761")  # type: ignore[arg-type]
    )
    assert h2 and len(h2) == 32

    # Branch 3: client_version surrogate fallback
    h3, a3 = extract_hassh(FakeConnExtra({"client_version": "SSH-2.0-Test"}))  # type: ignore[arg-type]
    assert h3 and a3 and "client:SSH-2.0-Test" in a3


@pytest.mark.asyncio
async def test_sandbox_executors_mocked() -> None:
    # Firecracker unavailable path
    fc = FirecrackerSandbox()
    fc._available = False
    code, msg = await fc.execute("id", "/root")
    assert code == 1 and "Firecracker" in msg
    fc._available = True
    code2, _ = await fc.execute("id", "/root")
    assert code2 == 1

    # GVisor unavailable & mocked available paths
    gv = GVisorSandbox()
    gv._available = False
    c_gv, m_gv = await gv.execute("id", "~")
    assert c_gv == 1 and "gVisor" in m_gv

    fake_proc = AsyncMock()
    fake_proc.returncode = 0
    fake_proc.communicate = AsyncMock(return_value=(b"uid=0\n", b""))
    with patch("asyncio.create_subprocess_exec", return_value=fake_proc):
        ds = DockerSandbox()
        rc, out = await ds.execute("id", "~/work")
        assert rc == 0 and "uid=0" in out

        gv._available = True
        rc2, out2 = await gv.execute("id", "/root")
        assert rc2 == 0 and "uid=0" in out2

        sdk = DockerSDKSandbox()
        rc3, out3 = await sdk.execute("id", "/root")
        assert rc3 == 0 and "uid=0" in out3

    assert create_sandbox("firecracker").__class__ is FirecrackerSandbox
    assert create_sandbox("docker").__class__ is DockerSandbox


@pytest.mark.asyncio
async def test_sftp_browsing_read_and_honeytoken(tmp_path: Path) -> None:
    import json

    settings = Settings()
    settings.honeypot.listen_host = "127.0.0.1"
    settings.honeypot.ssh_port = 0
    settings.honeypot.host_key_path = str(tmp_path / "host_ed25519")
    settings.honeypot.tty_log_dir = str(tmp_path / "tty")
    settings.honeypot.download_dir = str(tmp_path / "downloads")
    settings.honeypot.auth_accept_after = 1
    settings.anomaly.enabled = False
    settings.output.jsonl_path = str(tmp_path / "events.jsonl")
    settings.output.console_enabled = False

    server, bus = await start_server(settings)
    try:
        port = server.sockets[0].getsockname()[1]
        async with asyncssh.connect(
            "127.0.0.1",
            port=port,
            username="root",
            password="password123",
            known_hosts=None,
            config=None,
            gss_host=None,
            preferred_auth="password",
        ) as conn:
            async with conn.start_sftp_client() as sftp:
                assert "root" in await sftp.listdir("/")
                assert "notes.txt" in await sftp.listdir("/root")
                assert "hostname" in await sftp.listdir("/etc")
                async with sftp.open("/root/.aws/credentials", "rb") as fh:
                    content = await fh.read()
                    assert b"AKIA" in content
                with pytest.raises(asyncssh.SFTPError):
                    await sftp.remove("/etc/hostname")
        await asyncio.sleep(0.15)
    finally:
        server.close()
        await server.wait_closed()
        await bus.close()

    rows = [json.loads(ln) for ln in (tmp_path / "events.jsonl").read_text(encoding="utf-8").splitlines()]
    assert any(r["eventid"] == "cowriex.honeytoken.access" for r in rows)
