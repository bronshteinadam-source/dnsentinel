"""CLI smoke/integration tests via click's CliRunner. These exercise the
offline command paths (no root, NIC, or network), which is most of the
user-facing surface."""
from __future__ import annotations

from click.testing import CliRunner
from scapy.all import wrpcap

from dnsentinel.cli import cli
from dnsentinel.scenario import build_arp_packets, build_dns_packets


def test_help_lists_groups():
    result = CliRunner().invoke(cli, ["--help"])
    assert result.exit_code == 0
    for word in ("attack", "defend", "report", "simulate"):
        assert word in result.output


def test_simulate_fast_runs_and_flags():
    result = CliRunner().invoke(cli, ["simulate", "--fast"])
    assert result.exit_code == 0
    assert "mismatch" in result.output.lower() or "ALERT" in result.output


def test_arp_monitor_pcap(tmp_path):
    cap = tmp_path / "arp.pcap"
    wrpcap(str(cap), build_arp_packets())
    result = CliRunner().invoke(cli, ["defend", "arp-monitor", "--pcap", str(cap)])
    assert result.exit_code == 0
    assert "arp_anomaly" in result.output


def test_dns_monitor_pcap_flags_short_ttl(tmp_path):
    cap = tmp_path / "dns.pcap"
    wrpcap(str(cap), build_dns_packets())
    # no --trusted reachable offline, but answer-change + short-TTL still fire
    result = CliRunner().invoke(cli, ["defend", "dns-monitor", "--pcap", str(cap)])
    assert result.exit_code == 0
    assert "answer changed" in result.output or "short TTL" in result.output


def test_arp_monitor_requires_iface_or_pcap():
    result = CliRunner().invoke(cli, ["defend", "arp-monitor"])
    assert result.exit_code != 0
    assert "iface" in result.output.lower() or "pcap" in result.output.lower()


def test_report_roundtrip_and_html(tmp_path):
    # produce a report via simulate, then render it and export HTML
    rep = tmp_path / "s.json"
    r1 = CliRunner().invoke(cli, ["simulate", "--fast", "--report", str(rep)])
    assert r1.exit_code == 0 and rep.exists()

    r2 = CliRunner().invoke(cli, ["report", str(rep)])
    assert r2.exit_code == 0
    assert "simulate" in r2.output

    html = tmp_path / "s.html"
    r3 = CliRunner().invoke(cli, ["report", str(rep), "--html", str(html)])
    assert r3.exit_code == 0 and html.exists()
    assert "<html" in html.read_text().lower()
