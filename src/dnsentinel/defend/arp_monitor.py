"""Passive ARP spoofing detector.

Classic arpwatch-style approach: keep a table of ip -> mac bindings built
from observed ARP traffic, and flag it the moment an IP's binding changes
without a plausible reason (e.g. the gateway suddenly "moving" to a new
MAC is exactly what attack/arp_spoof.py does to a victim).

The detection logic (`check_binding`) is a pure function over a plain
dict, decoupled from scapy's sniff loop, so it's fully unit-tested
without root or a live NIC - and it's the same logic a real IDS rule
would encode.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..core.report import SessionReport


def check_binding(known: dict[str, str], ip: str, mac: str) -> str | None:
    """Update `known` in place with (ip -> mac). Returns an alert string if
    this ip was already bound to a *different* mac (classic ARP spoofing
    signature), else None.
    """
    prev = known.get(ip)
    known[ip] = mac
    if prev is not None and prev != mac:
        return f"{ip} changed MAC: {prev} -> {mac} (possible ARP spoofing)"
    return None


def check_duplicate_mac(mac_to_ips: dict[str, set[str]], ip: str, mac: str) -> str | None:
    """A single MAC suddenly answering for several IPs (gateway + victim,
    say) is the other half of the same signature - update in place and
    flag it."""
    ips = mac_to_ips.setdefault(mac, set())
    ips.add(ip)
    if len(ips) > 1:
        return f"{mac} now claims multiple IPs: {sorted(ips)} (possible ARP spoofing)"
    return None


@dataclass
class ArpMonitor:
    iface: str | None = None
    report: SessionReport = None  # type: ignore[assignment]
    pcap: str | None = None       # analyze a saved capture instead of live
    save_pcap: str | None = None  # write flagged packets here for Wireshark
    _bindings: dict[str, str] = field(default_factory=dict)
    _mac_to_ips: dict[str, set[str]] = field(default_factory=dict)
    _evidence: list = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.report is None:
            self.report = SessionReport(mode="defend.arp-monitor")

    def process_pair(self, ip: str, mac: str, log, table=None) -> bool:
        """Evaluate one observed (ip, mac) binding. Returns True if flagged."""
        flagged = False
        for alert in (
            check_binding(self._bindings, ip, mac),
            check_duplicate_mac(self._mac_to_ips, ip, mac),
        ):
            if alert:
                flagged = True
                log.alert(alert)
                self.report.add_event("arp_anomaly", alert, ip=ip, mac=mac)
        if not flagged:
            self.report.add_event("arp_seen", f"{ip} -> {mac}", ip=ip, mac=mac)
        if table is not None:
            table.upsert(ip, (ip, mac), flagged=flagged)
        return flagged

    def process_packet(self, pkt, log, table=None) -> bool:
        from scapy.all import ARP

        if ARP in pkt and pkt[ARP].op in (1, 2):  # who-has or is-at
            ip, mac = pkt[ARP].psrc, pkt[ARP].hwsrc
            if ip and mac and mac != "00:00:00:00:00:00":
                flagged = self.process_pair(ip, mac, log, table)
                if flagged and self.save_pcap:
                    self._evidence.append(pkt)
                return flagged
        return False

    def _flush_evidence(self, log) -> None:
        if self.save_pcap and self._evidence:
            from scapy.all import wrpcap

            wrpcap(self.save_pcap, self._evidence)
            log.good(f"wrote {len(self._evidence)} flagged packet(s) to {self.save_pcap}")

    def run(self) -> None:
        from ..core import logging_utils as log
        from ..core.logging_utils import BindingTable
        from ..core.packet_source import feed

        mode = f"pcap={self.pcap}" if self.pcap else f"iface={self.iface}"
        log.banner("DNSentinel - defend arp-monitor")
        log.info(f"{mode}  (passive - learning bindings)\n")

        with BindingTable("ARP bindings", ["IP", "MAC"]) as table:
            try:
                feed(
                    lambda pkt: self.process_packet(pkt, log, table),
                    iface=self.iface,
                    pcap=self.pcap,
                    bpf="arp",
                )
            except KeyboardInterrupt:
                log.info("stopped")
        self._flush_evidence(log)
