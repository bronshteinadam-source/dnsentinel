from scapy.all import DNS, DNSQR, IP, UDP

from dnsentinel.attack.dns_spoof import build_spoofed_response, match_query


def _make_query(src="192.168.50.30", dst="192.168.50.20", qname="example.com."):
    return (
        IP(src=src, dst=dst)
        / UDP(sport=51234, dport=53)
        / DNS(id=0x1234, rd=1, qd=DNSQR(qname=qname))
    )


def test_match_query_matches_victim_and_domain():
    pkt = _make_query()
    result = match_query(pkt, victim_ip="192.168.50.30", domain_fqdns={"example.com."})
    assert result == "example.com."


def test_match_query_ignores_other_victim():
    pkt = _make_query(src="192.168.50.99")
    assert match_query(pkt, victim_ip="192.168.50.30", domain_fqdns={"example.com."}) is None


def test_match_query_ignores_other_domain():
    pkt = _make_query(qname="not-spoofed.com.")
    assert match_query(pkt, victim_ip="192.168.50.30", domain_fqdns={"example.com."}) is None


def test_match_query_ignores_responses():
    pkt = _make_query()
    pkt[DNS].qr = 1  # make it look like a response, not a query
    assert match_query(pkt, victim_ip="192.168.50.30", domain_fqdns={"example.com."}) is None


def test_build_spoofed_response_swaps_src_dst_and_sets_fake_ip():
    query = _make_query()
    response = build_spoofed_response(query, fake_value="10.0.0.66")

    assert response[IP].src == "192.168.50.20"
    assert response[IP].dst == "192.168.50.30"
    assert response[UDP].sport == 53
    assert response[UDP].dport == 51234
    assert response[DNS].id == 0x1234
    assert response[DNS].qr == 1
    assert response[DNS].an[0].rdata == "10.0.0.66"
    assert response[DNS].an[0].rrname == b"example.com."
