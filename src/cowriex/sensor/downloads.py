"""Safe attacker download URL extraction and SHA256 artifact quarantine."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

_URL_RE = re.compile(r"(https?|ftp|tftp)://[^\s'\"`;|<>]+", re.IGNORECASE)
_DOWNLOAD_TOOLS = ("wget", "curl", "fetch", "tftp", "lwp-download", "python", "perl", "busybox")


def extract_download_urls(command: str) -> list[str]:
    """Extract remote payload URLs from attacker shell commands without fetching them."""
    if not command:
        return []
    seen: set[str] = set()
    urls: list[str] = []
    for match in _URL_RE.finditer(command):
        url = match.group(0).rstrip(".,);]")
        if url not in seen:
            seen.add(url)
            urls.append(url)
    return urls


def detect_download_tool(command: str) -> str:
    lower = command.lower()
    for tool in _DOWNLOAD_TOOLS:
        if re.search(rf"\b{re.escape(tool)}\b", lower):
            return tool
    return "unknown"


def save_captured_payload(
    data: bytes,
    download_dir: str | Path,
    filename: str = "",
    max_bytes: int = 10_000_000,
) -> dict[str, Any]:
    """Store captured payload bytes under <download_dir>/<sha256> safely (never executable)."""
    clipped = bytes(data[:max_bytes])
    digest = hashlib.sha256(clipped).hexdigest()
    target_dir = Path(download_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    target_path = target_dir / digest
    if not target_path.exists():
        target_path.write_bytes(clipped)
    return {
        "sha256": digest,
        "size": len(clipped),
        "filename": filename or digest[:16],
        "outfile": str(target_path),
    }
