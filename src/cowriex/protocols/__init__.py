"""Optional multi-protocol deception traps (HTTP and DNS) for Cowrie-X."""

from .dns_trap import start_dns_trap
from .http_trap import start_http_trap
from .telnet_trap import start_telnet_trap

__all__ = ["start_http_trap", "start_dns_trap", "start_telnet_trap"]
