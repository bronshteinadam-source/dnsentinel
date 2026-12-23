"""Pure-logic tests for pieces of the live modules that don't need a NIC:
ARP packet construction, the harden mitigation flow (with system calls
stubbed), and the root guard."""
from __future__ import annotations

import dnsentinel.defend.harden as harden_mod
from dnsentinel.attack.arp_spoof import build_arp_reply, build_arp_restore
from dnsentinel.core.netutils import require_root
from dnsentinel.core.report import SessionReport
from dnsentinel.defend.harden import ArpHardener


def test_build_arp_reply_is_forged_is_at():
    from scapy.all import ARP

    pkt = build_arp_reply(
        spoof_ip="192.168.50.1", target_ip="192.168.50.30",
        target_mac="02:00:00:00:00:30", attacker_mac="02:00:00:00:00:66",
    )
    assert pkt[ARP].op == 2  # is-at (reply)
    assert pkt[ARP].psrc == "192.168.50.1"   # claim to be the gateway
    assert pkt[ARP].pdst == "192.168.50.30"  # told to the victim


def test_build_arp_restore_carries_true_mac():
    from scapy.all import ARP

    pkt = build_arp_restore(
        real_ip="192.168.50.1", real_mac="02:00:00:00:00:01",
        other_ip="192.168.50.30", other_mac="02:00:00:00:00:30",
    )
    assert pkt[ARP].psrc == "192.168.50.1"
    assert pkt[ARP].hwsrc == "02:00:00:00:00:01"  # the real MAC, undoing the lie


def test_require_root_behaves_for_current_user():
    import os

    import pytest

    if hasattr(os, "geteuid") and os.geteuid() == 0:
        require_root("unit-test")  # as root: must not exit
    else:
        # as a normal user (e.g. a CI runner): must exit cleanly
        with pytest.raises(SystemExit):
            require_root("unit-test")


class _NullLog:
    def __getattr__(self, _name):
        return lambda *a, **k: None


def test_harden_pins_supplied_entries(monkeypatch):
    calls = []

    def fake_pin(iface, ip, mac):
        calls.append((iface, ip, mac))
        return True, f"pinned {ip} -> {mac}"

    monkeypatch.setattr(harden_mod, "pin_static_arp", fake_pin)

    report = SessionReport(mode="test")
    hardener = ArpHardener(
        iface="eth0", report=report,
        pins={"192.168.50.1": "02:00:00:00:00:01"}, learn_seconds=0,
    )
    hardener.run()

    assert calls == [("eth0", "192.168.50.1", "02:00:00:00:00:01")]
    assert any(e["kind"] == "arp_pin" for e in report.events)


def test_harden_with_nothing_to_pin_is_safe(monkeypatch):
    monkeypatch.setattr(harden_mod, "pin_static_arp", lambda *a: (True, "ok"))
    report = SessionReport(mode="test")
    ArpHardener(iface="eth0", report=report, pins={}, learn_seconds=0).run()
    # no pins, no learn -> no pin events, no crash
    assert not any(e["kind"] == "arp_pin" for e in report.events)
