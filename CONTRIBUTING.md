# Contributing

Thanks for taking a look. DNSentinel is small and the bar for a change is
simple: it stays easy to read, every bit of detection/attack *logic* has a
test that doesn't need a live network, and the whole thing stays safe to
run by accident.

## Setup

```bash
git clone https://github.com/bronshteinadam-source/dnsentinel
cd dnsentinel
make dev        # pip install -e ".[dev]"
make check      # ruff + mypy + pytest, the same gate CI runs
```

## Ground rules

- **Pure logic stays pure.** Detection and packet-crafting decisions live in
  functions that take plain values and return results (`match_query`,
  `check_binding`, `compare_answers`, `classify_rdata`, …), separate from the
  scapy sniff/send loops. That's what lets the tests run without root or a
  NIC. Keep new logic in that shape and test it directly.
- **Offline-testable.** If you add a detection signal, add a test that feeds
  it crafted packets (see `tests/test_pcap_replay.py`) — no live capture.
- **Green before PR.** `make check` must pass: `ruff check`, `mypy`, and the
  full `pytest` suite.
- **Safety guards stay.** Don't weaken the private-network guard or the root
  checks without a very good reason and a discussion first.

## Layout

See the "Project layout" section of the README. New attack modules go under
`attack/`, detection/mitigation under `defend/`, shared helpers under
`core/`.
