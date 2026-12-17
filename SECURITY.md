# Security policy

## Reporting a vulnerability

Please do **not** open a public issue for a security vulnerability in lanleak.

Preferred route: GitHub private vulnerability reporting (this repository's
**Security** tab → **Report a vulnerability**). Fallback: email the
maintainer at ehsassethi317@gmail.com (the commit-author address; the npm
registry lists the maintainer as ehsassethi@gmail.com).

Please include: affected version, platform (macOS/Linux/Windows), steps to
reproduce, and impact. Never include credentials, tokens, or private network
data in a report. lanleak is solo-maintained, so responses are best-effort.

## Scope notes (what lanleak is and isn't)

lanleak is a **read-only local audit tool**. It lists your own machine's
listening ports, probes your own loopback services, and prints fixes. It
never scans other hosts, never authenticates against services, and has no
telemetry.

A `LAN-visible, probe: unauthenticated` finding means the service answered a
credential-free loopback probe with a 2xx JSON response. It does **not** prove
remote reachability or exploitability from another device — a firewall, VLAN,
or client isolation may still block it. A probe in any other state
(`auth-required`, `responds`, `unknown`, `skipped`) establishes no exposure
and no safety. See "What it does NOT do" in the README for the full boundary
list.
