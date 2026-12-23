"""Unified packet source: live capture or offline pcap replay.

The detectors don't care where packets come from - a live NIC or a saved
capture. Live capture needs root + libpcap; pcap replay needs neither,
which is what makes `--pcap` analysis (and the self-contained `demo`)
runnable on any laptop with no setup.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path


def replay_pcap(path: str | Path) -> Iterator:
    """Yield packets from a saved capture. Pure file I/O - no libpcap, no
    root. Raises FileNotFoundError with a clear message if the path is bad.
    """
    from scapy.all import rdpcap

    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"capture file not found: {p}")
    yield from rdpcap(str(p))


def feed(
    handler: Callable,
    *,
    iface: str | None = None,
    pcap: str | None = None,
    bpf: str | None = None,
) -> None:
    """Drive `handler(pkt)` from either a live interface or a pcap file.

    Exactly one of `iface` / `pcap` should be set. Live mode defers to
    scapy's sniff (BPF-filtered in the kernel); offline mode reads the file
    and lets the handler's own pure matchers do the filtering, so no BPF
    compilation (and thus no libpcap) is needed.
    """
    if pcap:
        for pkt in replay_pcap(pcap):
            handler(pkt)
        return

    from scapy.all import sniff

    sniff(iface=iface, filter=bpf, prn=handler, store=False)
