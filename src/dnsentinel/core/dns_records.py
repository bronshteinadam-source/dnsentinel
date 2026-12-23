"""DNS record-type helpers shared by the spoofer and the monitor.

Keeping this pure (no scapy sniffing, just value inspection) means the
"what kind of record is this" decision is unit-tested on its own and both
the attack and defense sides agree on it.
"""
from __future__ import annotations

import ipaddress


def classify_rdata(value: str) -> str:
    """Infer the DNS record type to use for a spoof target from its value:

        "10.0.0.66"          -> "A"      (IPv4)
        "fd00::1"            -> "AAAA"   (IPv6)
        "evil.example.com"   -> "CNAME"  (a name, not an address)

    This lets `--map domain=value` accept any of the three without the user
    having to also specify the type.
    """
    try:
        ip = ipaddress.ip_address(value)
        return "AAAA" if ip.version == 6 else "A"
    except ValueError:
        return "CNAME"


def build_rr(rrname, value: str, ttl: int = 60):
    """Build the right scapy DNSRR for `value`, choosing A / AAAA / CNAME
    automatically. `rrname` is passed straight through (bytes or str)."""
    from scapy.all import DNSRR

    rtype = classify_rdata(value)
    # For CNAME, rdata must be dot-terminated to be a valid name on the wire.
    rdata = value if rtype != "CNAME" else value.rstrip(".") + "."
    return DNSRR(rrname=rrname, type=rtype, ttl=ttl, rdata=rdata)


def rdata_to_str(rdata) -> str:
    """Normalize an observed answer's rdata (bytes or str) to a plain str."""
    if isinstance(rdata, bytes):
        return rdata.decode(errors="ignore").rstrip(".")
    return str(rdata).rstrip(".")
