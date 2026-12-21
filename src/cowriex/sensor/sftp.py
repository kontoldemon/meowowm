"""Safe AsyncSSH SFTP honeypot subsystem that quarantines uploaded payloads by SHA256."""

from __future__ import annotations

import asyncio
import errno
import io
import stat
import time
from typing import TYPE_CHECKING, Any

import asyncssh

from .downloads import save_captured_payload

if TYPE_CHECKING:
    from .ssh import CowrieXSSHServer


class _CapturedUploadFile:
    """In-memory file handle for attacker SFTP uploads; saves to SHA256 quarantine on close."""

    def __init__(
        self,
        server: CowrieXSSHServer,
        remote_path: str,
        max_bytes: int = 10_000_000,
    ) -> None:
        self._server = server
        self._remote_path = remote_path
        self._max_bytes = max_bytes
        self._buf = io.BytesIO()
        self._closed = False

    def seek(self, offset: int, whence: int = 0) -> int:
        return self._buf.seek(min(offset, self._max_bytes), whence)

    def write(self, data: bytes) -> int:
        if self._closed:
            return 0
        pos = self._buf.tell()
        if pos >= self._max_bytes:
            return len(data)
        remaining = self._max_bytes - pos
        self._buf.write(data[:remaining])
        return len(data)

    def read(self, length: int = -1) -> bytes:
        return self._buf.read(length)

    def stat(self) -> asyncssh.SFTPAttrs:
        size = self._buf.getbuffer().nbytes
        now = int(time.time())
        return asyncssh.SFTPAttrs(
            size=size,
            permissions=stat.S_IFREG | 0o644,
            atime=now,
            mtime=now,
        )

    def setstat(self, attrs: asyncssh.SFTPAttrs) -> None:
        return None

    def flush(self) -> None:
        return None

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        data = self._buf.getvalue()
        if not self._server.settings.honeypot.enable_download_capture:
            return
        meta = save_captured_payload(
            data,
            self._server.settings.honeypot.download_dir,
            filename=self._remote_path,
            max_bytes=self._max_bytes,
        )
        asyncio.create_task(
            self._server.emit_event(
                "cowriex.session.file_upload",
                {
                    "filename": self._remote_path,
                    "sha256": meta["sha256"],
                    "size": meta["size"],
                    "outfile": meta["outfile"],
                },
            )
        )


class CowrieXSFTPServer(asyncssh.SFTPServer):
    """Virtual SFTP server that safely captures uploaded attacker files without touching the host FS."""

    def __init__(self, chan: asyncssh.SSHServerChannel) -> None:
        super().__init__(chan)
        self._server: CowrieXSSHServer | None = getattr(chan.get_connection(), "_owner", None)
        self._fake_files: dict[str, bytes] = {
            "/etc/hostname": b"prod-node-01\n",
            "/root/notes.txt": b"backup schedule: 02:00 UTC daily\n",
            "/root/.aws/credentials": b"[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n",
        }

    def _decode(self, path: bytes | str) -> str:
        raw = path.decode("utf-8", errors="ignore") if isinstance(path, bytes) else str(path)
        return raw if raw.startswith("/") else f"/root/{raw}"

    def open(self, path: bytes, pflags: int, attrs: asyncssh.SFTPAttrs) -> Any:
        remote_path = self._decode(path)
        is_write = bool(pflags & (asyncssh.FXF_WRITE | asyncssh.FXF_CREAT | asyncssh.FXF_TRUNC))
        if is_write:
            if self._server is not None:
                return _CapturedUploadFile(self._server, remote_path)
            raise asyncssh.SFTPPermissionDenied("Read-only filesystem")

        content = self._fake_files.get(remote_path)
        if content is None:
            raise asyncssh.SFTPNoSuchFile(f"No such file: {remote_path}")
        if self._server is not None and ".aws/credentials" in remote_path:
            asyncio.create_task(
                self._server.emit_event(
                    "cowriex.honeytoken.access",
                    {"input": f"sftp get {remote_path}", "honeytoken": remote_path},
                )
            )
        return _ReadOnlyVirtualFile(content)

    def stat(self, path: bytes) -> asyncssh.SFTPAttrs:
        remote_path = self._decode(path)
        now = int(time.time())
        if remote_path in ("/", "/root", "/etc", "/tmp", "/root/.aws"):
            return asyncssh.SFTPAttrs(size=4096, permissions=stat.S_IFDIR | 0o755, atime=now, mtime=now)
        if remote_path in self._fake_files:
            return asyncssh.SFTPAttrs(
                size=len(self._fake_files[remote_path]),
                permissions=stat.S_IFREG | 0o644,
                atime=now,
                mtime=now,
            )
        raise asyncssh.SFTPNoSuchFile(f"No such file: {remote_path}")

    def lstat(self, path: bytes) -> asyncssh.SFTPAttrs:
        return self.stat(path)

    def fstat(self, file_obj: Any) -> asyncssh.SFTPAttrs:
        return file_obj.stat()

    def realpath(self, path: bytes) -> bytes:
        p = self._decode(path)
        if p in ("/root/", "/root/."):
            return b"/root"
        return p.encode("utf-8")

    def listdir(self, path: bytes) -> list[bytes]:
        remote_path = self._decode(path).rstrip("/") or "/"
        if remote_path == "/":
            return [b"etc", b"root", b"tmp"]
        if remote_path == "/root":
            return [b".aws", b"notes.txt"]
        if remote_path == "/etc":
            return [b"hostname"]
        if remote_path == "/tmp":
            return []
        raise asyncssh.SFTPNoSuchFile(f"No such directory: {remote_path}")

    def remove(self, path: bytes) -> None:
        raise asyncssh.SFTPPermissionDenied("Operation not permitted")

    def mkdir(self, path: bytes, attrs: asyncssh.SFTPAttrs) -> None:
        return None

    def rmdir(self, path: bytes) -> None:
        raise asyncssh.SFTPPermissionDenied("Operation not permitted")


class _ReadOnlyVirtualFile:
    def __init__(self, content: bytes) -> None:
        self._buf = io.BytesIO(content)

    def seek(self, offset: int, whence: int = 0) -> int:
        return self._buf.seek(offset, whence)

    def read(self, length: int = -1) -> bytes:
        return self._buf.read(length)

    def write(self, data: bytes) -> int:
        raise OSError(errno.EROFS, "Read-only file")

    def stat(self) -> asyncssh.SFTPAttrs:
        now = int(time.time())
        return asyncssh.SFTPAttrs(
            size=self._buf.getbuffer().nbytes,
            permissions=stat.S_IFREG | 0o644,
            atime=now,
            mtime=now,
        )

    def close(self) -> None:
        return None

    def flush(self) -> None:
        return None
