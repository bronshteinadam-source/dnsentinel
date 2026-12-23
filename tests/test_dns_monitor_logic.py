from dnsentinel.defend.dns_monitor import compare_answers, flag_short_ttl


def test_compare_answers_no_alert_when_matching():
    assert compare_answers("192.168.50.20", "192.168.50.20") is None


def test_compare_answers_alert_on_mismatch():
    alert = compare_answers("10.0.0.66", "192.168.50.20")
    assert alert is not None
    assert "10.0.0.66" in alert and "192.168.50.20" in alert


def test_compare_answers_no_alert_when_trusted_lookup_failed():
    assert compare_answers("10.0.0.66", None) is None


def test_flag_short_ttl_below_threshold():
    alert = flag_short_ttl(5, min_ttl=30)
    assert alert is not None
    assert "5" in alert and "30" in alert


def test_flag_short_ttl_at_or_above_threshold_is_fine():
    assert flag_short_ttl(30, min_ttl=30) is None
    assert flag_short_ttl(3600, min_ttl=30) is None
