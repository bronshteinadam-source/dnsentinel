from dnsentinel.core.dns_records import build_rr, classify_rdata, rdata_to_str


def test_classify_ipv4_is_a():
    assert classify_rdata("10.0.0.66") == "A"
    assert classify_rdata("192.168.50.1") == "A"


def test_classify_ipv6_is_aaaa():
    assert classify_rdata("fd00::1") == "AAAA"
    assert classify_rdata("2001:db8::dead:beef") == "AAAA"


def test_classify_name_is_cname():
    assert classify_rdata("evil.example.com") == "CNAME"
    assert classify_rdata("phish.lab") == "CNAME"


def test_build_rr_sets_type_and_dot_terminates_cname():
    a = build_rr("bank.lab.", "10.0.0.66")
    assert a.sprintf("%type%") == "A"
    assert a.rdata == "10.0.0.66"

    aaaa = build_rr("bank.lab.", "fd00::1")
    assert aaaa.sprintf("%type%") == "AAAA"

    cname = build_rr("bank.lab.", "evil.example.com")
    assert cname.sprintf("%type%") == "CNAME"
    # dot-terminated on the wire (scapy stores names as bytes)
    assert rdata_to_str(cname.rdata) == "evil.example.com"


def test_rdata_to_str_handles_bytes_and_str():
    assert rdata_to_str(b"evil.example.com.") == "evil.example.com"
    assert rdata_to_str("10.0.0.66") == "10.0.0.66"
