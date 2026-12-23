"""The spoofer's dry-run path must build and record a forged response but
never hand it to the send function."""
from __future__ import annotations

from scapy.all import DNS, DNSQR, IP, UDP

from dnsentinel.attack.dns_spoof import DNSSpoofer
from dnsentinel.core.report import SessionReport


class _NullLog:
    def __getattr__(self, _name):
        return lambda *a, **k: None


def _query(qname="bank.lab.", src="192.168.50.30"):
    return (
        IP(src=src, dst="192.168.50.20")
        / UDP(sport=51234, dport=53)
        / DNS(id=0x42, rd=1, qd=DNSQR(qname=qname))
    )


def test_dry_run_does_not_send():
    sent = []
    report = SessionReport(mode="test")
    spoofer = DNSSpoofer(
        iface="eth0", victim_ip="192.168.50.30",
        spoof_map={"bank.lab": "10.0.0.66"}, report=report, dry_run=True,
    )
    spoofer.handle(_query(), send_fn=lambda *a, **k: sent.append(a), log=_NullLog())

    assert sent == []  # nothing put on the wire
    assert any(e["kind"] == "dns_spoof_dryrun" for e in report.events)


def test_real_run_sends():
    sent = []
    report = SessionReport(mode="test")
    spoofer = DNSSpoofer(
        iface="eth0", victim_ip="192.168.50.30",
        spoof_map={"bank.lab": "10.0.0.66"}, report=report, dry_run=False,
    )
    spoofer.handle(_query(), send_fn=lambda *a, **k: sent.append(a), log=_NullLog())

    assert len(sent) == 1
    assert any(e["kind"] == "dns_spoof_sent" for e in report.events)


def test_non_matching_query_ignored():
    sent = []
    report = SessionReport(mode="test")
    spoofer = DNSSpoofer(
        iface="eth0", victim_ip="192.168.50.30",
        spoof_map={"bank.lab": "10.0.0.66"}, report=report,
    )
    # different domain -> no spoof
    spoofer.handle(_query(qname="other.lab."), send_fn=lambda *a, **k: sent.append(a), log=_NullLog())
    assert sent == []
    assert report.events == []
