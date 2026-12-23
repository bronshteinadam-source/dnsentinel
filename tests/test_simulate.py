from dnsentinel.core.report import SessionReport
from dnsentinel.simulate import run_simulation


class _SilentLog:
    """A no-op logger so the simulation runs headless in CI."""

    def banner(self, *_a, **_k): ...
    def info(self, *_a, **_k): ...
    def good(self, *_a, **_k): ...
    def warn(self, *_a, **_k): ...
    def alert(self, *_a, **_k): ...


def _run():
    report = SessionReport(mode="simulate")
    return run_simulation(report, _SilentLog(), sleep_fn=lambda _s: None)


def test_simulation_fires_every_detector():
    report = _run()
    kinds = {e["kind"] for e in report.events}
    # The three real detectors must all trigger on the scripted attack.
    assert "arp_anomaly" in kinds
    assert "dns_mismatch" in kinds
    assert "dns_short_ttl" in kinds


def test_simulation_records_a_clean_baseline_first():
    report = _run()
    kinds = [e["kind"] for e in report.events]
    # Baseline ARP + a clean DNS lookup are recorded before any anomaly.
    assert kinds.index("arp_seen") < kinds.index("arp_anomaly")
    assert "dns_ok" in kinds


def test_simulation_notes_the_mitigation():
    report = _run()
    assert any(e["kind"] == "mitigation_note" for e in report.events)


def test_simulation_summary_counts_detections():
    report = _run()
    summary = report.summary()
    assert "arp_anomaly" in summary and "dns_mismatch" in summary
