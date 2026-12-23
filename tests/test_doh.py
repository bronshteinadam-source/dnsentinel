from dnsentinel.defend.dns_monitor import parse_doh_json


def test_parse_doh_json_returns_first_a_record():
    data = {"Answer": [{"name": "example.com", "type": 1, "data": "93.184.216.34"}]}
    assert parse_doh_json(data) == "93.184.216.34"


def test_parse_doh_json_skips_non_a_records():
    # type 5 is CNAME - the A record after it is what we want.
    data = {"Answer": [{"type": 5, "data": "alias.example."}, {"type": 1, "data": "1.2.3.4"}]}
    assert parse_doh_json(data) == "1.2.3.4"


def test_parse_doh_json_handles_no_answer():
    assert parse_doh_json({"Answer": []}) is None
    assert parse_doh_json({}) is None
