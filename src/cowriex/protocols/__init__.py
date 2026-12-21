"""Optional multi-protocol deception traps (HTTP and DNS) for Cowrie-X."""

from .dns_trap import start_dns_trap
from .http_trap import start_http_trap

__all__ = ["start_http_trap", "start_dns_trap"]
