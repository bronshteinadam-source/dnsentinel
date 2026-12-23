"""Shared synthetic-traffic builders for the sample captures.

Both `scripts/make_samples.py` (which writes samples/*.pcap) and the
offline-replay tests build their packets here, so the pcap on disk and the
packets the tests assert on come from one definition. This is lab-only
fiction: .lab never routes publicly and every address is RFC1918.
"""
from __future__ import annotations

GATEWAY_IP = "192.168.50.1"
GATEWAY_MAC = "02:00:00:00:00:01"
DNS_SERVER_IP = "192.168.50.20"
VICTIM_IP = "192.168.50.30"
VICTIM_MAC = "02:00:00:00:00:30"
ATTACKER_MAC = "02:00:00:00:00:66"

# The honest answers the real DNS server would give.
TRUSTED_ANSWERS = {
    "bank.lab.": "192.168.50.80",
    "shop.lab.": "192.168.50.81",
}
ATTACKER_IP = "10.66.66.66"


def scenario_resolver(qname: str, _server: str):
    """Deterministic offline 'trusted resolver' for replay tests/samples:
    returns the known-correct answer so dns-monitor has a baseline to
    compare the poisoned wire answer against, without any network."""
    return TRUSTED_ANSWERS.get(qname if qname.endswith(".") else qname + ".")


def build_arp_packets() -> list:
    """Normal bindings, then the gateway + DNS server 'moving' to the
    attacker's MAC - the signature `attack arp-spoof` leaves behind."""
    from scapy.all import ARP, Ether

    def arp(psrc, hwsrc):
        # broadcast is-at (gratuitous ARP) - what a poisoner actually sprays
        return Ether(src=hwsrc, dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=2, psrc=psrc, hwsrc=hwsrc, pdst=psrc, hwdst="ff:ff:ff:ff:ff:ff"
        )

    return [
        arp(GATEWAY_IP, GATEWAY_MAC),       # legitimate gateway
        arp(VICTIM_IP, VICTIM_MAC),         # legitimate victim
        arp(GATEWAY_IP, ATTACKER_MAC),      # !! gateway now at attacker's MAC
        arp(DNS_SERVER_IP, ATTACKER_MAC),   # !! one MAC now claims two IPs
    ]


def build_dns_packets() -> list:
    """An honest response, a poisoned one for the same name, and a poisoned
    one with a giveaway short TTL."""
    from scapy.all import DNS, DNSQR, DNSRR, IP, UDP

    def resp(qname, rdata, ttl=300, src=DNS_SERVER_IP):
        return (
            IP(src=src, dst=VICTIM_IP)
            / UDP(sport=53, dport=51000)
            / DNS(id=1, qr=1, aa=1, qd=DNSQR(qname=qname),
                  an=DNSRR(rrname=qname, type="A", ttl=ttl, rdata=rdata))
        )

    return [
        resp("shop.lab.", TRUSTED_ANSWERS["shop.lab."]),      # honest -> passes
        resp("bank.lab.", TRUSTED_ANSWERS["bank.lab."]),      # honest baseline
        resp("bank.lab.", ATTACKER_IP),                       # poisoned -> answer changed
        resp("bank.lab.", ATTACKER_IP, ttl=5),                # poisoned + short TTL
    ]
