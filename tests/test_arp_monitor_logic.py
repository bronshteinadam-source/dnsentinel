from dnsentinel.defend.arp_monitor import check_binding, check_duplicate_mac


def test_check_binding_first_sighting_is_fine():
    known = {}
    assert check_binding(known, "192.168.50.1", "aa:aa:aa:aa:aa:aa") is None
    assert known["192.168.50.1"] == "aa:aa:aa:aa:aa:aa"


def test_check_binding_same_mac_again_is_fine():
    known = {"192.168.50.1": "aa:aa:aa:aa:aa:aa"}
    assert check_binding(known, "192.168.50.1", "aa:aa:aa:aa:aa:aa") is None


def test_check_binding_flags_mac_change():
    known = {"192.168.50.1": "aa:aa:aa:aa:aa:aa"}
    alert = check_binding(known, "192.168.50.1", "bb:bb:bb:bb:bb:bb")
    assert alert is not None
    assert "aa:aa:aa:aa:aa:aa" in alert
    assert "bb:bb:bb:bb:bb:bb" in alert
    # and the table is updated to the new (attacker-claimed) binding
    assert known["192.168.50.1"] == "bb:bb:bb:bb:bb:bb"


def test_check_duplicate_mac_flags_one_mac_two_ips():
    mac_to_ips = {}
    assert check_duplicate_mac(mac_to_ips, "192.168.50.1", "cc:cc:cc:cc:cc:cc") is None
    alert = check_duplicate_mac(mac_to_ips, "192.168.50.20", "cc:cc:cc:cc:cc:cc")
    assert alert is not None
    assert "192.168.50.1" in alert and "192.168.50.20" in alert
