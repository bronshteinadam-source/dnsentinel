# How the attack works, and how DNSentinel catches it

This is the walkthrough behind `dnsentinel simulate`. It explains the attack as
a system, then maps each step to the detection signal that catches it.

## 1. The setup

DNS over UDP/53 has no authentication. A client asks "what's the IP for
`bank.lab`?" and accepts the first well-formed answer that:

- comes from the server's IP and port,
- carries the same 16-bit transaction ID it sent,
- echoes the same question.

All three are visible to anyone who can see the query. So the security of a
plain DNS lookup rests entirely on *who can see the query and answer first* —
not on any secret. That's the whole game.

## 2. Getting on-path (ARP poisoning)

On a LAN, machines find each other by MAC address, resolved via ARP — another
unauthenticated protocol. An attacker sends the victim an unsolicited "the
gateway is at *my* MAC" and the gateway "the victim is at *my* MAC". Both cache
it. Now every packet between them flows through the attacker, who forwards it on
so nothing looks broken.

`attack arp-spoof` does exactly this, enabling IP forwarding so the victim keeps
working, and restoring the real bindings on exit.

**Detection — `arp-monitor`:** an IP whose MAC suddenly changes, or a single MAC
that starts answering for several IPs, are the direct fingerprints of this.
Both are flagged from passive observation; neither has an innocent explanation
on a stable network.

**Prevention — `harden`:** pinning the gateway's real MAC as a permanent kernel
neighbor entry means the forged "is-at" is simply ignored, and step 2 fails
before step 3 can happen.

## 3. Forging the answer (DNS spoofing)

On-path, the attacker sees the victim's query — including its transaction ID and
source port — and sends back a reply that matches all three checks above, with
an attacker-chosen address, before the real server's answer arrives. The victim
caches the lie for the record's TTL.

`attack dns-spoof` crafts that reply (A, AAAA or CNAME) and races it in.

**Detection — `dns-monitor`,** three independent signals:

1. **Trusted cross-check.** Resolve the same name independently — over plain UDP
   to a resolver you trust, or over DNS-over-HTTPS, which an on-path attacker
   who only controls UDP/53 can't also forge. If the wire answer disagrees,
   that's a mismatch.
2. **Answer consistency.** If the same name resolves to one value and then a
   different value within the same capture, something is injecting answers. This
   needs no external resolver, so it works on an offline capture.
3. **Short TTL.** Poisoners favor short TTLs so the lie is re-requested — and
   re-injected — often. An unusually low TTL is a soft corroborating signal.

## 4. Why DNSSEC / DoH / DoT are the real fix

The detection above catches an attack in progress; the structural fix is
authentication. DNSSEC signs records so a forged answer fails validation.
DNS-over-HTTPS/TLS encrypts and authenticates the channel so an on-path
attacker can't read the query or forge the reply in the first place — which is
why `dns-monitor --doh` uses HTTPS as the trustworthy side of its cross-check.

## 5. Mapping it back to the tool

| Attack step | Command | Caught / prevented by |
|---|---|---|
| Get on-path | `attack arp-spoof` | `arp-monitor` (binding change, duplicate MAC); `harden` prevents |
| Forge the answer | `attack dns-spoof` | `dns-monitor` (mismatch, answer-change, short TTL) |
| Evidence | `--report`, `--save-pcap` | JSON/HTML report + a pcap of flagged packets |

Run `dnsentinel simulate` to see steps 2–4 fire through the real detection code,
or replay the captures in `samples/` with `defend ... --pcap`.
