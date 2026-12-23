#!/usr/bin/env python3
"""Generate the sample captures shipped in samples/.

    python3 scripts/make_samples.py

Writes:
  samples/arp_spoofing.pcap   - a gateway/DNS-server ARP takeover
  samples/dns_poisoning.pcap  - an honest answer + two forged answers

These are what the README's `defend ... --pcap samples/...` examples and the
offline-replay tests run against, so anyone can see detection work without
root, a NIC, or the lab.
"""
from __future__ import annotations

import sys
from pathlib import Path

# Allow running straight from a checkout without installing.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from scapy.all import wrpcap  # noqa: E402

from dnsentinel.scenario import build_arp_packets, build_dns_packets  # noqa: E402


def main() -> None:
    out = Path(__file__).resolve().parent.parent / "samples"
    out.mkdir(exist_ok=True)

    wrpcap(str(out / "arp_spoofing.pcap"), build_arp_packets())
    wrpcap(str(out / "dns_poisoning.pcap"), build_dns_packets())
    print(f"wrote samples to {out}")


if __name__ == "__main__":
    main()
