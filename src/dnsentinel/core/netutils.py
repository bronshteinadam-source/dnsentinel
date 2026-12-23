"""Low-level network helpers shared by attack and defense modules.

Kept separate from scapy's sniff loops so the pure logic here (ip-privacy
checks, binding comparisons) can be unit tested without root, a NIC, or
live traffic.
"""
from __future__ import annotations

import ipaddress
import os
import subprocess
import sys


def iface_is_private(get_addr) -> bool:
    """Return True if the address `get_addr()` resolves to is a private
    (RFC1918 / ULA) address.

    `get_addr` is injected (rather than importing scapy here) so this stays
    testable with a plain lambda. Real callers pass
    ``lambda: scapy.all.get_if_addr(iface)``.
    """
    try:
        addr = get_addr()
        return ipaddress.ip_address(addr).is_private
    except Exception:
        return False


def require_root(tool_name: str) -> None:
    """Exit with a clear message if not running as root.

    Raw sockets, packet injection, and `ip neigh` all need root; failing
    fast with a readable message beats a stack trace from inside scapy.
    """
    if os.geteuid() != 0:
        sys.exit(
            f"[dnsentinel] '{tool_name}' needs raw socket access - re-run with sudo.\n"
            f"  e.g. sudo dnsentinel {tool_name} ..."
        )


def parse_kv_list(pairs: tuple[str, ...], sep: str = "=") -> dict[str, str]:
    """Parse ('a=b', 'c=d') into {'a': 'b', 'c': 'd'} with a friendly error
    on malformed entries - used for --map domain=ip and --pin ip=mac."""
    out: dict[str, str] = {}
    for item in pairs:
        if sep not in item:
            raise ValueError(f"expected 'key{sep}value', got {item!r}")
        k, v = item.split(sep, 1)
        k, v = k.strip(), v.strip()
        if not k or not v:
            raise ValueError(f"empty key or value in {item!r}")
        out[k] = v
    return out


def pin_static_arp(iface: str, ip: str, mac: str) -> tuple[bool, str]:
    """Pin one static ARP/neighbor entry via `ip neigh replace`.

    Returns (ok, message). Shells out rather than using scapy because this
    is a kernel routing-table change, not a packet to send.
    """
    cmd = ["ip", "neigh", "replace", ip, "lladdr", mac, "dev", iface, "nud", "permanent"]
    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        return True, f"pinned {ip} -> {mac} on {iface}"
    except FileNotFoundError:
        return False, "the 'ip' command is not available on this system"
    except subprocess.CalledProcessError as e:
        return False, f"failed to pin {ip}: {e.stderr.strip() or e}"


def normalize_fqdn(domain: str) -> str:
    """'example.com' -> 'example.com.' (DNS wire format is always dot-terminated)."""
    return domain.rstrip(".") + "."
