"""DNSentinel CLI entry point.

    dnsentinel attack dns-spoof   ...
    dnsentinel attack arp-spoof   ...
    dnsentinel defend arp-monitor...
    dnsentinel defend dns-monitor...
    dnsentinel defend harden     ...
    dnsentinel report <file.json>

Every attack/defend command accepts --report PATH to save a JSON session
report on exit (Ctrl+C), and every attack command is refused on a non-RFC1918
interface unless you pass --force - see README "Authorized use only".
"""
from __future__ import annotations

import sys
import time

import click

from .core.netutils import iface_is_private, parse_kv_list, require_root
from .core.report import SessionReport, load_report, render_report, render_report_html


def _guard_private_iface(iface: str, force: bool) -> None:
    from scapy.all import get_if_addr

    if force:
        return
    if not iface_is_private(lambda: get_if_addr(iface)):
        sys.exit(
            f"[dnsentinel] refusing to run: '{iface}' is not on a private (RFC1918) "
            "network.\nThis tool is for your own authorized lab/pentest scope only. "
            "Pass --force if you are certain you have authorization."
        )


def _finish(report: SessionReport, report_path: str | None) -> None:
    from .core import logging_utils as log

    log.banner("summary")
    log.info(report.summary())
    if report_path:
        path = report.save(report_path)
        log.good(f"report saved to {path}")


@click.group()
@click.version_option(package_name="dnsentinel")
def cli() -> None:
    """DNSentinel - DNS attack simulation and defense toolkit."""


# ---------------------------------------------------------------- attack --

@cli.group()
def attack() -> None:
    """Offensive modules: on-path DNS spoofing and ARP positioning."""


@attack.command("dns-spoof")
@click.option("--iface", required=True, help="Interface on the lab network, e.g. eth0")
@click.option("--victim-ip", required=True, help="Victim's IP to spoof responses to")
@click.option("--map", "maps", multiple=True, required=True, metavar="DOMAIN=VALUE",
              help="Domain to spoof and the value to answer with - IPv4 (A), IPv6 (AAAA) "
                   "or a hostname (CNAME), auto-detected. Repeatable.")
@click.option("--report", "report_path", default=None, help="Save a JSON session report here")
@click.option("--dry-run", is_flag=True, help="Build and log forged responses but never send them")
@click.option("--force", is_flag=True, help="Skip the private-network safety guard")
def attack_dns_spoof(
    iface: str, victim_ip: str, maps: tuple[str, ...],
    report_path: str | None, dry_run: bool, force: bool,
) -> None:
    """Respond to a victim's DNS queries before the real server does."""
    require_root("attack dns-spoof")
    if not dry_run:
        _guard_private_iface(iface, force)
    from .attack.dns_spoof import DNSSpoofer

    spoof_map = parse_kv_list(maps)
    report = SessionReport(
        mode="attack.dns-spoof",
        params={"iface": iface, "victim_ip": victim_ip, "map": spoof_map, "dry_run": dry_run},
    )
    DNSSpoofer(iface=iface, victim_ip=victim_ip, spoof_map=spoof_map, report=report, dry_run=dry_run).run()
    _finish(report, report_path)


@attack.command("arp-spoof")
@click.option("--iface", required=True)
@click.option("--victim-ip", required=True)
@click.option("--gateway-ip", required=True)
@click.option("--interval", default=2.0, show_default=True, help="Seconds between poison bursts")
@click.option("--report", "report_path", default=None)
@click.option("--force", is_flag=True)
def attack_arp_spoof(
    iface: str, victim_ip: str, gateway_ip: str,
    interval: float, report_path: str | None, force: bool,
) -> None:
    """Poison victim<->gateway ARP caches to sit on-path between them."""
    require_root("attack arp-spoof")
    _guard_private_iface(iface, force)
    from .attack.arp_spoof import ArpSpoofer

    report = SessionReport(
        mode="attack.arp-spoof",
        params={"iface": iface, "victim_ip": victim_ip, "gateway_ip": gateway_ip},
    )
    ArpSpoofer(iface=iface, victim_ip=victim_ip, gateway_ip=gateway_ip, interval=interval, report=report).run()
    _finish(report, report_path)


# ---------------------------------------------------------------- defend --

@cli.group()
def defend() -> None:
    """Defensive modules: detection and mitigation."""


@defend.command("arp-monitor")
@click.option("--iface", default=None, help="Interface to sniff live (needs root)")
@click.option("--pcap", "pcap", default=None, metavar="FILE",
              help="Analyze a saved capture instead of sniffing live (no root/NIC needed)")
@click.option("--save-pcap", "save_pcap", default=None, metavar="FILE",
              help="Write flagged packets here as evidence for Wireshark")
@click.option("--report", "report_path", default=None)
def defend_arp_monitor(iface: str | None, pcap: str | None, save_pcap: str | None, report_path: str | None) -> None:
    """Watch ARP traffic (live or from a pcap) and flag MAC/IP binding anomalies."""
    if not pcap:
        if not iface:
            raise click.UsageError("provide --iface for live capture, or --pcap FILE for offline analysis")
        require_root("defend arp-monitor")
    from .defend.arp_monitor import ArpMonitor

    report = SessionReport(mode="defend.arp-monitor", params={"iface": iface, "pcap": pcap})
    ArpMonitor(iface=iface, report=report, pcap=pcap, save_pcap=save_pcap).run()
    _finish(report, report_path)


@defend.command("dns-monitor")
@click.option("--iface", default=None, help="Interface to sniff live (needs root)")
@click.option("--pcap", "pcap", default=None, metavar="FILE",
              help="Analyze a saved capture instead of sniffing live (no root/NIC needed)")
@click.option("--save-pcap", "save_pcap", default=None, metavar="FILE",
              help="Write flagged packets here as evidence for Wireshark")
@click.option("--trusted-server", default="1.1.1.1", show_default=True,
              help="UDP resolver to cross-check answers against")
@click.option("--doh", "doh_url", default=None, metavar="URL",
              help="Verify over DNS-over-HTTPS instead (e.g. https://cloudflare-dns.com/dns-query). "
                   "Tamper-resistant; needs internet.")
@click.option("--min-ttl", default=30, show_default=True, help="Flag A records with a TTL below this")
@click.option("--report", "report_path", default=None)
def defend_dns_monitor(
    iface: str | None, pcap: str | None, save_pcap: str | None,
    trusted_server: str, doh_url: str | None, min_ttl: int, report_path: str | None,
) -> None:
    """Watch DNS responses (live or from a pcap) and flag spoofed/mismatched answers."""
    if not pcap:
        if not iface:
            raise click.UsageError("provide --iface for live capture, or --pcap FILE for offline analysis")
        require_root("defend dns-monitor")
    from .defend.dns_monitor import DNSMonitor, doh_resolver

    resolver_fn = None
    channel = f"udp://{trusted_server}"
    if doh_url:
        resolver_fn = lambda qname, _server: doh_resolver(qname, doh_url)  # noqa: E731
        channel = doh_url

    report = SessionReport(
        mode="defend.dns-monitor",
        params={"iface": iface, "pcap": pcap, "verify_channel": channel, "min_ttl": min_ttl},
    )
    DNSMonitor(
        iface=iface, trusted_server=trusted_server, min_ttl=min_ttl,
        report=report, resolver_fn=resolver_fn, pcap=pcap, save_pcap=save_pcap,  # type: ignore[arg-type]
    ).run()
    _finish(report, report_path)


@defend.command("harden")
@click.option("--iface", required=True)
@click.option("--pin", "pins", multiple=True, metavar="IP=MAC", help="Static entry to pin. Repeatable.")
@click.option("--learn", "learn_seconds", default=0, help="Passively learn bindings for N seconds, then pin them")
@click.option("--report", "report_path", default=None)
def defend_harden(iface: str, pins: tuple[str, ...], learn_seconds: int, report_path: str | None) -> None:
    """Pin static ARP entries so forged replies are ignored by the kernel."""
    require_root("defend harden")
    from .defend.harden import ArpHardener

    report = SessionReport(
        mode="defend.harden",
        params={"iface": iface, "pins": list(pins), "learn_seconds": learn_seconds},
    )
    ArpHardener(iface=iface, pins=parse_kv_list(pins), learn_seconds=learn_seconds, report=report).run()
    _finish(report, report_path)


# -------------------------------------------------------------- simulate --

@cli.command("simulate")
@click.option("--fast", is_flag=True, help="Skip the pauses between steps")
@click.option("--report", "report_path", default=None, help="Save a JSON session report here")
def simulate_cmd(fast: bool, report_path: str | None) -> None:
    """Replay an on-path DNS attack through the real detectors - no root, NIC or lab needed."""
    from .core import logging_utils as log
    from .simulate import run_simulation

    report = SessionReport(mode="simulate")
    sleep_fn = (lambda _s: None) if fast else time.sleep
    run_simulation(report, log, sleep_fn=sleep_fn)
    _finish(report, report_path)


# ---------------------------------------------------------------- report --

@cli.command("report")
@click.argument("report_path")
@click.option("--html", "html_out", default=None, metavar="FILE",
              help="Write a standalone HTML evidence report to this path")
def report_cmd(report_path: str, html_out: str | None) -> None:
    """Pretty-print a saved JSON session report (or export it as HTML)."""
    data = load_report(report_path)
    if html_out:
        from pathlib import Path

        Path(html_out).write_text(render_report_html(data))
        click.echo(f"HTML report written to {html_out}")
    else:
        click.echo(render_report(data))


def main() -> None:
    from scapy.error import Scapy_Exception

    try:
        cli()
    except (ImportError, Scapy_Exception) as e:
        if "libpcap" in str(e):
            sys.exit(
                "[dnsentinel] libpcap is not installed, so scapy can't capture packets.\n"
                "  Debian/Kali: sudo apt install libpcap0.8\n"
                "  Fedora/RHEL: sudo dnf install libpcap"
            )
        raise
    except PermissionError:
        sys.exit("[dnsentinel] permission denied - this needs root (sudo).")


if __name__ == "__main__":
    main()
