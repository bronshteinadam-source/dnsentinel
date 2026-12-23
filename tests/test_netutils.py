from dnsentinel.core.netutils import iface_is_private, normalize_fqdn, parse_kv_list


def test_iface_is_private_true_for_rfc1918():
    assert iface_is_private(lambda: "192.168.50.10") is True
    assert iface_is_private(lambda: "10.0.0.5") is True
    assert iface_is_private(lambda: "172.30.29.21") is True


def test_iface_is_private_false_for_public():
    assert iface_is_private(lambda: "8.8.8.8") is False


def test_iface_is_private_false_on_lookup_error():
    def boom():
        raise RuntimeError("no such interface")

    assert iface_is_private(boom) is False


def test_normalize_fqdn_adds_trailing_dot():
    assert normalize_fqdn("example.com") == "example.com."
    assert normalize_fqdn("example.com.") == "example.com."


def test_parse_kv_list_basic():
    assert parse_kv_list(("a=b", "c=d")) == {"a": "b", "c": "d"}


def test_parse_kv_list_rejects_malformed():
    import pytest

    with pytest.raises(ValueError):
        parse_kv_list(("no-equals-sign",))
