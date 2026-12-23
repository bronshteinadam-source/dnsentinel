"""Passive DNS spoofing / cache poisoning detector.

Two independent signals, each a pure function for testability:

1. compare_answers(): sniff a response on the wire, then look the same
   name up directly against a trusted resolver (bypassing whatever path
   the sniffed response took). A mismatch means *something* between the
   client and the real authoritative chain is lying - exactly what
   attack/dns_spoof.py does.

2. flag_short_ttl(): poisoners favor short TTLs so their lie gets
   re-asked (and re-injected) often; an unusually low TTL on an A record
   is a soft signal worth surfacing even without a mismatch.

Doing the trusted lookup is pluggable (`resolver_fn`) so tests can inject
a fake resolver instead of hitting the network.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from ..core.dns_records import rdata_to_str
from ..core.report import SessionReport


def compare_answers(observed_ip: str, trusted_ip: str | None) -> str | None:
    if trusted_ip is None:
        return None  # trusted lookup failed/unavailable - not itself an alert
    if observed_ip != trusted_ip:
        return f"answer mismatch: wire said {observed_ip}, trusted resolver said {trusted_ip}"
    return None


def flag_short_ttl(ttl: int, min_ttl: int) -> str | None:
    if ttl < min_ttl:
        return f"suspiciously short TTL ({ttl}s < {min_ttl}s threshold)"
    return None


def check_answer_consistency(seen: dict[str, str], domain: str, observed: str) -> str | None:
    """Update `seen` in place with (domain -> observed). Returns an alert if
    this domain was already seen resolving to a *different* value in the same
    stream - a strong poisoning signal that needs no external resolver, so it
    works on an offline capture. Pure function, directly unit-tested.
    """
    prev = seen.get(domain)
    seen[domain] = observed
    if prev is not None and prev != observed:
        return f"answer changed: {domain} was {prev}, now {observed} (possible poisoning)"
    return None


def default_resolver(qname: str, trusted_server: str, timeout: float = 2.0) -> str | None:
    """Query `trusted_server` directly over UDP for an A record, bypassing the
    system resolver (which may itself be poisoned).

    Good enough for an isolated lab where the trusted server is your own bind9,
    but the UDP channel itself is on-path-spoofable - for an untrusted network
    prefer `doh_resolver`, which verifies over HTTPS.
    """
    try:
        from scapy.all import DNS, DNSQR, IP, UDP, sr1

        pkt = IP(dst=trusted_server) / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname=qname))
        resp = sr1(pkt, timeout=timeout, verbose=False)
        if resp and resp.haslayer(DNS) and resp[DNS].an:
            return resp[DNS].an[0].rdata
    except Exception:
        pass
    return None


def parse_doh_json(data: dict) -> str | None:
    """Pull the first A record (type 1) out of an RFC 8484 JSON DoH response.
    Pure function so it's unit-testable without a network round-trip."""
    for answer in data.get("Answer", []):
        if answer.get("type") == 1:  # A record
            return answer.get("data")
    return None


def doh_resolver(qname: str, doh_url: str, timeout: float = 3.0) -> str | None:
    """Resolve `qname` over DNS-over-HTTPS (JSON API, RFC 8484 style).

    The verification channel is HTTPS to a known resolver, so an on-path
    attacker who can spoof plaintext UDP/53 can't forge this cross-check too -
    which is the whole point of verifying out-of-band. Needs internet; for an
    air-gapped lab use the UDP `default_resolver` against your own server.
    """
    import json
    import urllib.parse
    import urllib.request

    name = qname.rstrip(".")
    query = urllib.parse.urlencode({"name": name, "type": "A"})
    req = urllib.request.Request(
        f"{doh_url}?{query}", headers={"accept": "application/dns-json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return parse_doh_json(json.load(resp))
    except Exception:
        return None


@dataclass
class DNSMonitor:
    iface: str | None = None
    trusted_server: str = "1.1.1.1"
    report: SessionReport = None  # type: ignore[assignment]
    min_ttl: int = 30
    resolver_fn: Callable[[str, str], str | None] = None  # type: ignore[assignment]
    pcap: str | None = None       # analyze a saved capture instead of live
    save_pcap: str | None = None  # write flagged packets here for Wireshark

    def __post_init__(self) -> None:
        if self.resolver_fn is None:
            self.resolver_fn = default_resolver
        if self.report is None:
            self.report = SessionReport(mode="defend.dns-monitor")
        self._evidence: list = []
        self._seen_answers: dict[str, str] = {}

    def process_packet(self, pkt, log) -> bool:
        """Inspect one packet; emit alerts and record events. Returns True if
        the packet was flagged (so the caller can collect it as evidence).
        This is the whole detection decision in one pure-ish method, which is
        what the pcap-replay tests exercise directly.
        """
        from scapy.all import DNS, DNSRR

        if DNS not in pkt or pkt[DNS].qr != 1 or not pkt[DNS].an:
            return False
        an = pkt[DNS].an[0]  # DNS.an is a PacketListField as of scapy 2.8
        if not isinstance(an, DNSRR) and not hasattr(an, "rdata"):
            return False
        qname = an.rrname.decode(errors="ignore")
        observed = rdata_to_str(an.rdata)
        if not observed:
            return False
        ttl = int(getattr(an, "ttl", 0))
        domain = qname.rstrip(".")

        trusted = self.resolver_fn(qname, self.trusted_server)
        mismatch = compare_answers(observed, trusted)
        changed = check_answer_consistency(self._seen_answers, domain, observed)
        short_ttl = flag_short_ttl(ttl, self.min_ttl)

        if mismatch:
            log.alert(f"{domain}: {mismatch}")
            self.report.add_event("dns_mismatch", mismatch, domain=domain, observed=observed, trusted=trusted)
        if changed:
            log.alert(f"{domain}: {changed}")
            self.report.add_event("dns_answer_changed", changed, domain=domain, observed=observed)
        if short_ttl:
            log.warn(f"{domain}: {short_ttl}")
            self.report.add_event("dns_short_ttl", short_ttl, domain=domain, ttl=ttl)
        if not (mismatch or changed or short_ttl):
            self.report.add_event("dns_ok", f"{domain} -> {observed}", domain=domain)

        if mismatch or changed or short_ttl:
            if self.save_pcap:
                self._evidence.append(pkt)
            return True
        return False

    def _flush_evidence(self, log) -> None:
        if self.save_pcap and self._evidence:
            from scapy.all import wrpcap

            wrpcap(self.save_pcap, self._evidence)
            log.good(f"wrote {len(self._evidence)} flagged packet(s) to {self.save_pcap}")

    def run(self) -> None:
        from ..core import logging_utils as log
        from ..core.packet_source import feed

        mode = f"pcap={self.pcap}" if self.pcap else f"iface={self.iface}"
        log.banner("DNSentinel - defend dns-monitor")
        log.info(f"{mode} trusted_server={self.trusted_server} min_ttl={self.min_ttl}s")
        log.info("Ctrl+C to stop\n" if not self.pcap else "replaying capture...\n")

        try:
            feed(
                lambda pkt: self.process_packet(pkt, log),
                iface=self.iface,
                pcap=self.pcap,
                bpf="udp port 53",
            )
        except KeyboardInterrupt:
            log.info("stopped")
        self._flush_evidence(log)
