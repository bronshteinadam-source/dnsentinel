
from dnsentinel.core.report import (
    SessionReport,
    load_report,
    render_report,
    render_report_html,
)


def test_session_report_records_events_and_summarizes():
    report = SessionReport(mode="attack.dns-spoof", params={"iface": "eth0"})
    report.add_event("dns_spoof_sent", "example.com -> 10.0.0.66")
    report.add_event("dns_spoof_sent", "other.com -> 10.0.0.66")
    report.add_event("dns_spoof_failed", "no match")

    summary = report.summary()
    assert "dns_spoof_sent=2" in summary
    assert "dns_spoof_failed=1" in summary


def test_session_report_save_and_reload_roundtrip(tmp_path):
    report = SessionReport(mode="defend.arp-monitor", params={"iface": "eth0"})
    report.add_event("arp_anomaly", "gateway MAC changed")

    path = report.save(tmp_path / "session.json")
    assert path.exists()

    data = load_report(path)
    assert data["mode"] == "defend.arp-monitor"
    assert data["event_count"] == 1
    assert data["events"][0]["kind"] == "arp_anomaly"

    text = render_report(data)
    assert "defend.arp-monitor" in text
    assert "arp_anomaly" in text


def test_empty_report_summary_is_readable():
    report = SessionReport(mode="defend.harden")
    assert "no events recorded" in report.summary()


def test_render_html_is_standalone_and_shows_events():
    data = {
        "mode": "defend.dns-monitor",
        "started_at": "2026-01-01T00:00:00Z",
        "ended_at": "2026-01-01T00:01:00Z",
        "event_count": 2,
        "params": {"iface": "eth0"},
        "events": [
            {"ts": "t1", "kind": "dns_ok", "detail": "example.com -> 1.2.3.4"},
            {"ts": "t2", "kind": "dns_mismatch", "detail": "wire said 10.0.0.66"},
        ],
    }
    out = render_report_html(data)
    assert "<!doctype html>" in out.lower()
    assert "dns_mismatch" in out
    assert "10.0.0.66" in out
    # one real detection fired -> the verdict must reflect that
    assert "1 detection" in out


def test_render_html_escapes_untrusted_detail():
    data = {
        "mode": "x", "started_at": "", "ended_at": "", "event_count": 1, "params": {},
        "events": [{"ts": "t", "kind": "dns_ok", "detail": "<script>evil()</script>"}],
    }
    out = render_report_html(data)
    assert "<script>evil()" not in out
    assert "&lt;script&gt;" in out


def test_render_html_clean_session_verdict():
    data = {
        "mode": "simulate", "started_at": "", "ended_at": "", "event_count": 1, "params": {},
        "events": [{"ts": "t", "kind": "dns_ok", "detail": "fine"}],
    }
    out = render_report_html(data)
    assert "No detections fired" in out
