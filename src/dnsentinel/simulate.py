"""Self-contained attack -> detection walkthrough. No root, no NIC, no lab.

`dnsentinel simulate` replays a scripted on-path DNS attack through the EXACT
detection functions the live `defend` commands use - check_binding,
check_duplicate_mac, compare_answers, flag_short_ttl. Nothing here is a canned
animation: the alerts you see are the real detectors firing on the attack's
own traffic pattern, so it's an honest demonstration that the defense catches
the offense. Runs anywhere Python runs, which makes it the thing to show when
you can't boot the whole three-VM lab.
"""
from __future__ import annotations

import time
from collections.abc import Callable

from .core.report import SessionReport
from .defend.arp_monitor import check_binding, check_duplicate_mac
from .defend.dns_monitor import compare_answers, flag_short_ttl

# A small fictional lab, matching the README's topology.
VICTIM = "192.168.50.30"
GATEWAY = "192.168.50.20"  # doubles as the lab's real DNS server
VICTIM_MAC = "00:15:5d:00:aa:01"
GATEWAY_MAC = "00:15:5d:00:bb:02"
ATTACKER_MAC = "00:15:5d:00:cc:66"
DOMAIN = "example.lab"
REAL_IP = "192.168.50.20"
FAKE_IP = "10.0.0.66"
MIN_TTL = 30
FORGED_TTL = 5


def run_simulation(
    report: SessionReport,
    log,
    sleep_fn: Callable[[float], None] = time.sleep,
    pause: float = 1.2,
) -> SessionReport:
    """Drive the scripted attack through the real detectors, narrating each
    step and recording events into `report`. Returns the same report so the
    whole run is assertable in tests."""
    bindings: dict[str, str] = {}
    mac_to_ips: dict[str, set[str]] = {}

    log.banner("DNSentinel - simulation (no network needed)")
    log.info("Replaying an on-path DNS attack through the real detection logic.")
    log.info("Everything flagged below is the actual defender code firing.\n")

    # --- 1. Baseline: a healthy network --------------------------------------
    log.info("1) Baseline - the monitor learns who's who")
    for ip, mac in ((VICTIM, VICTIM_MAC), (GATEWAY, GATEWAY_MAC)):
        check_binding(bindings, ip, mac)
        check_duplicate_mac(mac_to_ips, ip, mac)
        log.good(f"   learned {ip} is-at {mac}")
        report.add_event("arp_seen", f"{ip} -> {mac}", ip=ip, mac=mac)
    sleep_fn(pause)

    # --- 2. A normal DNS lookup ----------------------------------------------
    log.info(f"2) Victim resolves {DOMAIN} - nothing wrong yet")
    assert compare_answers(REAL_IP, REAL_IP) is None
    log.good(f"   {DOMAIN} -> {REAL_IP} (matches the trusted resolver)")
    report.add_event("dns_ok", f"{DOMAIN} -> {REAL_IP}", domain=DOMAIN, ip=REAL_IP)
    sleep_fn(pause)

    # --- 3. Attacker gets on-path via ARP poisoning --------------------------
    log.info("3) Attacker ARP-poisons both sides to sit in the middle")
    # Tell the victim "the gateway is at MY mac", tell the gateway "the victim
    # is at MY mac" - exactly what attack/arp-spoof sends.
    for ip in (GATEWAY, VICTIM):
        alert = check_binding(bindings, ip, ATTACKER_MAC)
        dup = check_duplicate_mac(mac_to_ips, ip, ATTACKER_MAC)
        if alert:
            log.alert(alert)
            report.add_event("arp_anomaly", alert, ip=ip, mac=ATTACKER_MAC)
        if dup:
            log.alert(dup)
            report.add_event("arp_anomaly", dup, ip=ip, mac=ATTACKER_MAC)
    sleep_fn(pause)

    # --- 4. Attacker forges the DNS answer -----------------------------------
    log.info(f"4) Now on-path, attacker forges the answer for {DOMAIN}")
    mismatch = compare_answers(FAKE_IP, REAL_IP)
    if mismatch:
        log.alert(f"{DOMAIN}: {mismatch}")
        report.add_event(
            "dns_mismatch", mismatch, domain=DOMAIN, observed=FAKE_IP, trusted=REAL_IP
        )
    short = flag_short_ttl(FORGED_TTL, MIN_TTL)
    if short:
        log.warn(f"{DOMAIN}: {short}")
        report.add_event("dns_short_ttl", short, domain=DOMAIN, ttl=FORGED_TTL)
    sleep_fn(pause)

    # --- 5. What the mitigation would do -------------------------------------
    log.info("5) Mitigation: `dnsentinel defend harden` would have pinned")
    log.info(f"   {GATEWAY} -> {GATEWAY_MAC} as a static ARP entry, so the")
    log.info("   kernel would have ignored the forged reply in step 3 outright.")
    report.add_event(
        "mitigation_note",
        f"harden would pin {GATEWAY} -> {GATEWAY_MAC}",
        ip=GATEWAY,
        mac=GATEWAY_MAC,
    )

    return report
