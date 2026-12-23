"""End-to-end offline-replay tests: craft the synthetic attack traffic,
write it to a pcap, and confirm the real detectors flag it when replayed -
the same path `dnsentinel defend ... --pcap` takes. No root or NIC needed.
"""
from __future__ import annotations

from scapy.all import wrpcap

from dnsentinel.core.report import SessionReport
from dnsentinel.defend.arp_monitor import ArpMonitor
from dnsentinel.defend.dns_monitor import DNSMonitor, check_answer_consistency
from dnsentinel.scenario import (
    build_arp_packets,
    build_dns_packets,
    scenario_resolver,
)


class _NullLog:
    """Swallow log output during tests."""

    def __getattr__(self, _name):
        return lambda *a, **k: None


def test_arp_monitor_flags_takeover_from_pcap(tmp_path):
    path = tmp_path / "arp.pcap"
    wrpcap(str(path), build_arp_packets())

    report = SessionReport(mode="test")
    mon = ArpMonitor(report=report, pcap=str(path))
    mon.run()

    kinds = [e["kind"] for e in report.events]
    assert "arp_anomaly" in kinds
    # the gateway MAC change AND the duplicate-MAC signature both fire
    assert kinds.count("arp_anomaly") >= 2


def test_dns_monitor_flags_poisoning_from_pcap(tmp_path):
    path = tmp_path / "dns.pcap"
    wrpcap(str(path), build_dns_packets())

    report = SessionReport(mode="test")
    # offline: use the deterministic scenario resolver as the trusted baseline
    mon = DNSMonitor(report=report, pcap=str(path), resolver_fn=scenario_resolver, min_ttl=30)
    mon.run()

    kinds = {e["kind"] for e in report.events}
    assert "dns_mismatch" in kinds      # wire answer != trusted answer
    assert "dns_answer_changed" in kinds  # same name, two different answers
    assert "dns_short_ttl" in kinds     # the TTL=5 forged record


def test_dns_monitor_evidence_pcap_written(tmp_path):
    cap = tmp_path / "dns.pcap"
    wrpcap(str(cap), build_dns_packets())
    evidence = tmp_path / "evidence.pcap"

    report = SessionReport(mode="test")
    mon = DNSMonitor(
        report=report, pcap=str(cap), resolver_fn=scenario_resolver,
        min_ttl=30, save_pcap=str(evidence),
    )
    mon.run()

    assert evidence.exists()
    from scapy.all import rdpcap

    assert len(rdpcap(str(evidence))) >= 1  # at least the forged answers


def test_answer_consistency_pure():
    seen: dict[str, str] = {}
    assert check_answer_consistency(seen, "bank.lab", "1.1.1.1") is None
    assert check_answer_consistency(seen, "bank.lab", "1.1.1.1") is None  # same, fine
    alert = check_answer_consistency(seen, "bank.lab", "9.9.9.9")
    assert alert is not None and "1.1.1.1" in alert and "9.9.9.9" in alert


def test_missing_pcap_raises(tmp_path):
    import pytest

    report = SessionReport(mode="test")
    mon = DNSMonitor(report=report, pcap=str(tmp_path / "nope.pcap"))
    with pytest.raises(FileNotFoundError):
        mon.run()
