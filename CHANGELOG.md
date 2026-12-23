# Changelog

All notable changes to this project are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/).

## [0.1.0] - 2026-12-22

First release.

### Attack
- `attack dns-spoof` — on-path DNS spoofing / cache poisoning. Multiple
  `--map domain=value` rules; A, AAAA and CNAME auto-detected from the value.
  `--dry-run` builds and logs forged responses without sending them.
- `attack arp-spoof` — ARP cache poisoning for on-path positioning, with IP
  forwarding enabled while running and ARP tables restored on exit.

### Defend
- `defend arp-monitor` — flags MAC/IP binding changes and one-MAC-many-IPs.
- `defend dns-monitor` — cross-checks answers against a trusted UDP resolver
  or DNS-over-HTTPS, detects answer inconsistency within a stream, and flags
  short TTLs.
- `defend harden` — pins static ARP entries (`--pin`, or `--learn N`).
- Both monitors run live **or** offline from a capture (`--pcap FILE`), and
  can write flagged packets as evidence (`--save-pcap FILE`).

### Tooling
- `simulate` — self-contained attack→detection walkthrough, no root/NIC/lab.
- `report` — pretty-print a JSON session report or export it as HTML.
- Sample captures in `samples/` (regenerate with `scripts/make_samples.py`).
- 57 tests, CI across Python 3.10–3.12, ruff + mypy clean.
