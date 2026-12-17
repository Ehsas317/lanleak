# lanleak — launch copy

Working document for launch posts. Not shipped in the npm tarball (the
`files` field in `package.json` only includes `AGENTS.md`, `LICENSE`,
`README.md`, `bin`, `docs`, `hooks`, `package.json`, `src`).

## Show HN (needs an HN login — not posted yet)

**Title**

> Show HN: lanleak – see which local AI servers your laptop exposes to the LAN

**URL**

> https://github.com/Ehsas317/lanleak

**First comment**

> I built this because I kept asking the same question on café Wi-Fi: _what is my
> laptop actually serving to the network?_ `lsof` answers "which ports are
> open" but not "which of these would let a stranger use my GPU".
>
> `lanleak` answers that in one command. Real output from my own Mac:
>
> ```text
> $ npx -y lanleak
>
> # lanleak — what your laptop is serving
>   firewall: on
>   airplay  *:5000  [lan-visible]  probe: skipped (no known probe path for airplay)  pid 1657
>   ollama  *:11434  [lan-visible]  probe: unauthenticated  pid 62788
>   opencode  *:49374  [lan-visible]  probe: skipped (no known probe path for opencode)  pid 21261
>   rapportd  *:50863  [lan-visible]  probe: skipped (no known probe path for rapportd)  pid 1137
>   ollama  127.0.0.1:61200  [loopback-only]  probe: unauthenticated  pid 58923 iface:lo0
>
>   18 listeners | 7 LAN-visible | 1 LAN-visible with no auth
>   loopback-only = reachable only from this machine | lan-visible = reachable by anyone on the same network
>   probe states: unauthenticated = served a 2xx with no credentials; auth-required = demanded 401/403; responds = answered, auth not established; unknown = no HTTP response; skipped = no safe probe
>   note: airplay — AirPlay receiver — LAN visibility is normal; leave it unless you turn AirPlay off
>   fix: ollama — set OLLAMA_HOST=127.0.0.1 (or: docker run -p 127.0.0.1:11434:11434 ...)
>   fix: opencode — LAN access may be intentional (remote control) — if it is not, bind to 127.0.0.1; if it is, keep it but require authentication
>   note: rapportd — macOS Continuity/hand-off — LAN visibility is normal; leave it unless you disable those features
> ```
>
> The finding was mine: Ollama was listening on all interfaces with no
> authentication, and any device on that network could use my GPU.
>
> Three things I care about more than features:
>
> 1. **A skipped probe is never reported as "safe".** Every row says exactly
>    what was established — `unauthenticated`, `auth-required`, `responds`,
>    `unknown`, or `skipped` with the reason. `--strict` fails only on a
>    _proven_ exposure.
> 2. **Advice is service-specific.** `rapportd` and AirPlay get a `note:`
>    ("LAN visibility is normal") instead of a blind "bind to loopback" that
>    would break Continuity. Unknown services get conditional advice.
> 3. **It is read-only and local.** Loopback-only probes, no scanning of other
>    hosts, zero npm dependencies, no telemetry, no account. It prints fixes;
>    it never applies them.
>
> macOS, Linux, and Windows listener discovery; JSON/SARIF/Prometheus output; an
> MCP server and a Claude Code / OpenCode hook so agents can check themselves.
>
> Feedback welcome — especially: which service should get a specific
> remediation next, and which probe state you would name differently.

## Other channels (already posted)

- Medium: https://medium.com/@ehsassethi/your-laptop-is-serving-more-than-you-think-a709c2cf280c
- X: https://x.com/SethiEhsas16735/status/2133530712942997878
- Reddit r/LocalLLaMA: https://www.reddit.com/r/LocalLLaMA/comments/1yn0war/...
