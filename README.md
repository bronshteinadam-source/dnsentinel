# DNSentinel

![CI](https://github.com/bronshteinadam-source/dnsentinel/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Tests](https://img.shields.io/badge/tests-57%20passing-brightgreen)

A CLI that **carries out** on-path DNS attacks and **detects and stops** them,
in one tool. Built to show the whole problem end to end — positioning, payload,
detection, mitigation — instead of being one more script that fires a single
forged packet.

## Try it in 30 seconds (no root, no lab, no setup)

```bash
pip install -e .

# Watch an attack get caught, start to finish, in-process:
dnsentinel simulate

# Or run the real detectors over the included sample captures:
dnsentinel defend arp-monitor --pcap samples/arp_spoofing.pcap
dnsentinel defend dns-monitor --pcap samples/dns_poisoning.pcap
```

Those last two read packet captures, so they need no interface, no root, and no
libpcap — the exact same detection code the live `defend` commands use, just
fed from a file. That's what makes the whole thing runnable on any laptop.

## Why it's built this way

Most "DNS spoofing" demos send one forged packet and stop. That shows you can
call `scapy` — not that you understand the attack as a system: how the attacker
gets on-path at all, what a forged answer has to contain to be accepted, what
the attack looks like from the defender's chair, and how you'd actually catch
and kill it. DNSentinel is organized around that full loop:

| Stage | Offense (`attack`) | Defense (`defend`) |
|---|---|---|
| **Positioning** | `arp-spoof` — poisons victim↔gateway ARP caches to sit on-path | `arp-monitor` — flags a MAC that changes under an IP, or one MAC claiming many IPs |
| **Payload** | `dns-spoof` — races a forged answer back before the real one (A / AAAA / CNAME) | `dns-monitor` — trusted-resolver cross-check, same-name answer changes, short TTLs |
| **Persistence / cleanup** | restores ARP tables + disables forwarding on exit | `harden` — pins static ARP entries so forged replies are ignored |

![DNSentinel architecture](docs/architecture.svg)

Every run writes a structured JSON session report (`--report FILE`) —
timestamped events, exportable to HTML (`dnsentinel report run.json --html
run.html`). "I ran a tool" and "here is what it observed, and when" are
different things to hand someone.

## Authorized use only

This tool sends forged ARP and DNS packets and changes kernel neighbor-table
state. Running it against a network you don't own or aren't explicitly
authorized to test is illegal in most places (US: Computer Fraud and Abuse Act;
similar laws elsewhere) — the technique is the same whether it's a lab exercise
or an attack.

Every `attack` command refuses to run unless the interface's own address is on
a private (RFC1918) network — a guard against misfiring, **not** an
authorization system (it will still run on any private network). `--force`
bypasses it for a scoped, authorized engagement. See [SECURITY.md](SECURITY.md).

## How each piece works

**`attack dns-spoof`** sniffs for a victim's DNS queries and, for each name you
listed, crafts a reply carrying the *same transaction ID and question* plus
your chosen answer, then races it back. On-path, it wins that race almost every
time and the answer gets cached. `--map bank.lab=10.0.0.66` takes IPv4 (A),
IPv6 (AAAA) or a hostname (CNAME) — the record type is detected from the value.
`--dry-run` builds and logs the forged replies without putting them on the wire.

**`attack arp-spoof`** is why that race is winnable: it tells the victim "the
gateway is at my MAC" and the gateway the reverse, landing in the middle of
both directions. It enables IP forwarding while running (silent MITM, not a
DoS) and sends corrective ARP replies on exit so it doesn't leave the network
broken.

**`defend arp-monitor`** keeps a live IP↔MAC table and flags the two signatures
`arp-spoof` produces: an IP's MAC changing, and one MAC claiming several IPs.

**`defend dns-monitor`** watches DNS responses and raises three independent
signals: the answer disagreeing with a trusted resolver (plain UDP, or
`--doh https://cloudflare-dns.com/dns-query` for a tamper-resistant HTTPS
cross-check), the *same name* resolving to two different values in one stream
(works offline, needs no resolver), and a suspiciously short TTL. Flagged
packets can be written out with `--save-pcap evidence.pcap` for Wireshark.

**`defend harden`** pins ARP entries as permanent kernel neighbors
(`ip neigh replace … nud permanent`) so forged replies are ignored. `--learn N`
observes real bindings for N seconds first instead of you typing every MAC.

## Install

```bash
git clone https://github.com/bronshteinadam-source/dnsentinel
cd dnsentinel
pip install -e .          # add ".[dev]" for the test/lint tooling
```

Python 3.10+. Live capture needs root and libpcap (`apt install libpcap0.8` on
Debian/Kali — already there if `tcpdump` works). Offline `--pcap` analysis and
`simulate` need none of that.

## Live demo in the lab

Built and tested against an isolated Hyper-V lab: three Kali VMs on their own
internal switch with no path to the real LAN or internet — `attacker` running
this tool, a real bind9 `dns-server` to provide the honest answer, and a
`victim` making ordinary lookups. That isolation is what makes the `attack`
commands safe to run live.

```bash
# on the attacker box
sudo dnsentinel attack arp-spoof --iface eth0 --victim-ip 192.168.50.30 --gateway-ip 192.168.50.20
sudo dnsentinel attack dns-spoof --iface eth0 --victim-ip 192.168.50.30 --map bank.lab=10.0.0.66 --report attack.json

# on the defender box, catching it live
sudo dnsentinel defend dns-monitor --iface eth0 --trusted-server 192.168.50.20 --save-pcap evidence.pcap --report defend.json
```

A deeper walkthrough of the attack and each detection signal is in
[docs/attack-explained.md](docs/attack-explained.md).

## Development

```bash
make dev      # install with dev tooling
make check    # ruff + mypy + pytest  (the CI gate)
make cov      # tests with coverage
make samples  # regenerate samples/*.pcap
```

57 tests cover every detection/attack *decision* — packet matching, response
crafting, binding and answer-consistency anomalies, TTL/mismatch checks, record
classification, report round-tripping — plus end-to-end offline replay of the
sample captures, all without root or a NIC. CI runs the suite, ruff, and mypy
on Python 3.10–3.12.

## Project layout

```
src/dnsentinel/
  cli.py              click entry point: attack / defend / simulate / report
  scenario.py         synthetic-traffic builders for the sample captures
  simulate.py         self-contained attack -> detection walkthrough
  core/
    netutils.py        private-net guard, root check, ARP pinning, parsing
    dns_records.py     A / AAAA / CNAME classification + RR building
    packet_source.py   unified live-sniff / pcap-replay packet feed
    logging_utils.py   rich console output + live binding table
    report.py          SessionReport: structured JSON/HTML evidence log
  attack/
    dns_spoof.py       forged DNS response crafting + sniff loop (+ dry-run)
    arp_spoof.py       ARP cache poisoning, with cleanup on exit
  defend/
    arp_monitor.py     IP/MAC binding anomaly detection
    dns_monitor.py     trusted-resolver + DoH cross-check, answer-change, TTL
    harden.py          static ARP pinning mitigation
scripts/make_samples.py   writes samples/*.pcap
samples/                  ready-to-replay attack captures
tests/                    pure-logic + offline end-to-end tests
```

## License

MIT — see [LICENSE](LICENSE).
