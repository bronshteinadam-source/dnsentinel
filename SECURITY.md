# Security Policy

DNSentinel is an offensive **and** defensive security tool. It sends forged
ARP and DNS packets and changes kernel neighbor-table state. That power is
the point — and the reason it has to be handled carefully.

## Authorized use only

Use DNSentinel only on networks you own or have **explicit written
authorization** to test. The spoofing techniques are identical whether
they run in a lab or against someone else's network; only authorization
makes one of them legal. Unauthorized use may violate the US Computer
Fraud and Abuse Act and equivalent laws elsewhere.

The `attack` commands refuse to run on a non-RFC1918 interface unless you
pass `--force`. That guard prevents an accidental misfire; it is **not** an
authorization system and does not make running against a private network
you don't control acceptable.

## Reporting a vulnerability

If you find a security issue in DNSentinel itself (not in a network you're
testing with it), please do not open a public issue. Instead, email the
maintainer with:

- a description of the issue and its impact,
- steps to reproduce,
- any suggested fix.

You'll get an acknowledgement within a few days. Please give a reasonable
window to address the issue before any public disclosure.

## Scope

In scope: the DNSentinel code — command injection, unsafe file handling,
the safety guards being bypassable in unintended ways.

Out of scope: the fact that the tool can spoof DNS/ARP (that's its
documented purpose), and anything you do to a network with it.
