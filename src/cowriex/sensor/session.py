"""Interactive SSH shell session for Cowrie-X (Command Registry + Hybrid VFS/LLM)."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

import asyncssh

from ..commands import CommandAdapter
from ..commands.base import commands as cmd_registry
from ..vfs import VirtualFileSystem
from ..vfs_agent import VFSAgent, VFSContext
from .downloads import detect_download_tool, extract_download_urls
from .sftp import CowrieXSFTPServer
from .tty import detect_fuzz

if TYPE_CHECKING:
    from .ssh import CowrieXSSHServer


class CowrieXSession(asyncssh.SSHServerSession):
    """Interactive Linux shell session backed by local VFS and optional LLM fallback."""

    def __init__(self, server: CowrieXSSHServer) -> None:
        self.server = server
        self.chan: asyncssh.SSHServerChannel | None = None
        self._buffer = ""
        self._exec_cmd: str | None = None
        self._sftp_stream: asyncssh.SSHServerSession | None = None

        context = VFSContext(
            hostname=server.settings.honeypot.hostname,
            os_version=server.settings.honeypot.os_version,
            username=server.username or server.settings.honeypot.prompt_user,
            cwd=server.settings.honeypot.prompt_path,
        )
        self.vfs_agent = VFSAgent(server.settings.llm, context)
        self._command_fs = VirtualFileSystem.for_deception(
            server.settings.deception.level,
            server.settings.deception.seed_canary_keys,
        )

    def connection_made(self, chan: asyncssh.SSHServerChannel) -> None:
        self.chan = chan

    def pty_requested(
        self,
        term_type: str,
        term_size: tuple[int, int, int, int],
        term_modes: dict[int, int],
    ) -> bool:
        return True

    def shell_requested(self) -> bool:
        return True

    def exec_requested(self, command: str) -> bool:
        if command.startswith("scp ") and self.chan is not None:
            from asyncssh.stream import SSHServerStreamSession

            self.chan.set_encoding(None)
            scp_session = SSHServerStreamSession(None, CowrieXSFTPServer, 3, True)
            scp_session.connection_made(self.chan)
            if scp_session.exec_requested(command):
                self._sftp_stream = scp_session
                return True
        self._exec_cmd = command
        return True

    def subsystem_requested(self, subsystem: str) -> bool:
        if subsystem == "sftp" and self.chan is not None:
            from asyncssh.stream import SSHServerStreamSession

            self.chan.set_encoding(None)
            sftp_session = SSHServerStreamSession(None, CowrieXSFTPServer, 3, False)
            sftp_session.connection_made(self.chan)
            if sftp_session.subsystem_requested(subsystem):
                self._sftp_stream = sftp_session
                return True
        return False

    def session_started(self) -> None:
        if self._sftp_stream is not None:
            self._sftp_stream.session_started()
            return
        if self._exec_cmd is not None:
            asyncio.create_task(self._handle_exec(self._exec_cmd))
            return
        asyncio.create_task(self._send_welcome())

    def eof_received(self) -> bool | None:
        if self._sftp_stream is not None:
            return self._sftp_stream.eof_received()
        return False

    def connection_lost(self, exc: Exception | None) -> None:
        if self._sftp_stream is not None:
            self._sftp_stream.connection_lost(exc)

    async def _send_welcome(self) -> None:
        delay = float(self.server.settings.honeypot.banner_delay)
        if delay > 0:
            await asyncio.sleep(delay)
        banner = (
            f"Welcome to {self.server.settings.honeypot.os_version} (GNU/Linux 6.8.0-49-generic x86_64)\r\n\r\n"
            "Last login: Mon Dec 14 04:12:09 2026 from 10.0.2.15\r\n"
        )
        self._write(banner)
        self._write_prompt()

    async def _handle_exec(self, command: str) -> None:
        try:
            output = await self._execute_command(command)
            if output:
                self._write(output.replace("\n", "\r\n"))
                if not output.endswith("\n"):
                    self._write("\r\n")
        finally:
            if self.chan is not None:
                self.chan.exit(0)

    def data_received(self, data: str | bytes, datatype: asyncssh.DataType) -> None:
        if self._sftp_stream is not None:
            self._sftp_stream.data_received(data, datatype)
            return
        raw_bytes = data if isinstance(data, bytes) else data.encode("utf-8", errors="ignore")
        text = data.decode("utf-8", errors="ignore") if isinstance(data, bytes) else data
        if detect_fuzz(raw_bytes, self.server.src_ip):
            asyncio.create_task(
                self.server.emit_event("cowriex.session.fuzz", {"reason": "binary_fuzz_input"})
            )
            return

        for ch in text:
            if ch in ("\r", "\n"):
                self._write("\r\n")
                cmd = self._buffer.strip()
                self._buffer = ""
                if cmd:
                    asyncio.create_task(self._run_interactive(cmd))
                else:
                    self._write_prompt()
            elif ch in ("\x7f", "\b"):
                if self._buffer:
                    self._buffer = self._buffer[:-1]
                    self._write("\b \b")
            elif ch == "\x03":
                self._buffer = ""
                self._write("^C\r\n")
                self._write_prompt()
            elif ch == "\x04":
                if self.chan is not None:
                    self.chan.exit(0)
                return
            else:
                self._buffer += ch
                self._write(ch)

    async def _run_interactive(self, cmd: str) -> None:
        if cmd in ("exit", "logout"):
            self._write("logout\r\n")
            if self.chan is not None:
                self.chan.exit(0)
            return
        output = await self._execute_command(cmd)
        if output:
            self._write(output.replace("\n", "\r\n"))
            if not output.endswith("\n"):
                self._write("\r\n")
        self._write_prompt()

    async def _execute_command(self, cmd: str) -> str:
        self.server._tty_logger.record_input(cmd + "\n")
        anomaly_info: dict[str, object] = {}
        if self.server.anomaly_detector is not None:
            try:
                anomaly_info = (await asyncio.to_thread(self.server.anomaly_detector.score, cmd)) or {}
            except Exception:
                anomaly_info = {}

        await self.server.emit_event(
            "cowriex.command.input",
            {
                "input": cmd,
                **({"anomaly": anomaly_info} if anomaly_info else {}),
            },
        )

        # Check payload download URLs (wget/curl/tftp/etc.) safely without executing
        if self.server.settings.honeypot.enable_download_capture:
            urls = extract_download_urls(cmd)
            if urls:
                tool = detect_download_tool(cmd)
                for url in urls:
                    await self.server.emit_event(
                        "cowriex.session.file_download",
                        {"url": url, "tool": tool, "input": cmd},
                    )

        # Check canary honeytoken access
        for token_path in (
            "/root/.aws/credentials",
            "/root/.ssh/id_rsa",
            "/root/prod_backup_credentials.txt",
            "/.env",
            "/tmp/.hidden_miner_config",
        ):
            if token_path in cmd or token_path.rsplit("/", 1)[-1] in cmd:
                await self.server.emit_event(
                    "cowriex.honeytoken.access",
                    {"input": cmd, "honeytoken": token_path},
                )
                break

        # 1. Try fast local command registry first
        output = self._try_local_command(cmd)
        if output is None:
            # 2. Fall back to VFSAgent (LLM or realistic deterministic mock)
            output = await self.vfs_agent.run_command(cmd)

        self.server._tty_logger.record_output(output + ("\n" if output and not output.endswith("\n") else ""))
        await self.server.emit_event("cowriex.command.output", {"input": cmd, "output": output[:4000]})
        return output

    def _try_local_command(self, cmd: str) -> str | None:
        if any(op in cmd for op in ("|", ";", "&&", "||", "`", "$(", ">", "<")):
            return None
        parts = cmd.split()
        if not parts:
            return ""
        name = parts[0]
        handler_cls = cmd_registry.get(name)
        if handler_cls is None:
            return None
        try:
            adapter = CommandAdapter(
                fs=self._command_fs,
                hostname=self.server.settings.honeypot.hostname,
                username=self.server.username or self.server.settings.honeypot.prompt_user,
            )
            return adapter.run(cmd)
        except Exception:
            return None

    def _prompt(self) -> str:
        user = self.server.username or self.server.settings.honeypot.prompt_user
        host = self.server.settings.honeypot.hostname
        cwd = self.vfs_agent.context.cwd or "~"
        sigil = "#" if user == "root" else "$"
        return f"{user}@{host}:{cwd}{sigil} "

    def _write_prompt(self) -> None:
        self._write(self._prompt())

    def _write(self, text: str) -> None:
        if self.chan is not None:
            try:
                self.chan.write(text)
            except Exception:
                pass
