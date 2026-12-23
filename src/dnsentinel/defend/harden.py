"""Mitigation: pin static ARP entries so the kernel refuses to overwrite
them with a forged reply - the standard defense against attack/arp_spoof.py.

Two modes:
  --pin ip=mac (repeatable)   pin exactly the entries you already know
  --learn                     passively sniff for N seconds first, assume
                               the first MAC seen per IP is the real one,
                               then pin those
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..core.netutils import pin_static_arp
from ..core.report import SessionReport


@dataclass
class ArpHardener:
    iface: str
    report: SessionReport
    pins: dict[str, str] = field(default_factory=dict)  # ip -> mac, pre-supplied
    learn_seconds: int = 0

    def _learn(self) -> dict[str, str]:
        from scapy.all import ARP, sniff

        from ..core import logging_utils as log

        learned: dict[str, str] = {}
        log.info(f"learning bindings for {self.learn_seconds}s...")

        def on_pkt(pkt):
            if ARP in pkt and pkt[ARP].op in (1, 2):
                ip, mac = pkt[ARP].psrc, pkt[ARP].hwsrc
                if ip and mac and ip not in learned:
                    learned[ip] = mac
                    log.good(f"learned {ip} -> {mac}")

        sniff(iface=self.iface, filter="arp", prn=on_pkt, store=False, timeout=self.learn_seconds)
        return learned

    def run(self) -> None:
        from ..core import logging_utils as log

        log.banner("DNSentinel - defend harden")

        targets = dict(self.pins)
        if self.learn_seconds > 0:
            targets.update(self._learn())

        if not targets:
            log.warn("nothing to pin - pass --pin ip=mac or --learn N")
            return

        for ip, mac in targets.items():
            ok, msg = pin_static_arp(self.iface, ip, mac)
            (log.good if ok else log.warn)(msg)
            self.report.add_event("arp_pin" if ok else "arp_pin_failed", msg, ip=ip, mac=mac)
