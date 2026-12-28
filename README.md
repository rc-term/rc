# rc

[![CI](https://github.com/rc-term/rc/actions/workflows/ci.yml/badge.svg)](https://github.com/rc-term/rc/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Your terminal. Anywhere. Under your control.**

Run any interactive CLI — `claude`, `codex`, a shell, a training
script — in a persistent session that survives terminal
closes, daemon restarts, and tunnel failures. Detach,
reattach later, and optionally follow or steer the same
session from your iPhone over an end-to-end encrypted channel
through your own Cloudflare Tunnel.

One self-contained Go binary. No tmux, no Node.js, no
telemetry, no paid relay required (Cloudflare Tunnel on your
own domain is free), no mandatory cloud service. Local
sessions work fully offline. Exactly one phone is paired at a
time, via a one-time QR ceremony.

Project page: [rc-term.github.io/rc/about/](https://rc-term.github.io/rc/about/)

## Prerequisites

- macOS (Apple Silicon, tested) or Linux (best-effort). Local
  sessions need nothing but the `rc` binary.
- Build from source: Go ≥ 1.25 (`brew install go`). No prebuilt
  binaries are published yet.
- Only for iPhone remote access: `cloudflared`
  (`brew install cloudflared`), your own free Cloudflare account,
  and a domain whose DNS zone is on Cloudflare. The QR code in
  `rc pair` uses `qrencode` if present (`brew install qrencode`,
  optional; without it pairing prints the link instead).

## Install (macOS)

```sh
git clone https://github.com/rc-term/rc.git
cd rc
make install
```

`make install` builds the binary and registers a launchd agent
for the optional remote daemon; `rc run` itself needs no daemon.
On Linux, build with `go build` and run the binary directly.

## Quick start

```sh
rc run -- claude   # persistent session, attached immediately
rc                 # dashboard: sessions, state, one-key actions
rc ls              # same list from any shell
```

Detach with `Ctrl+\`; the session keeps running. Optional
phone access: `rc on`, then `rc pair` once (see below).

## Daily use — the whole interface

```sh
rc                        # dashboard: state + sessions + actions (interactive TTY)
rc run -- claude          # start a session, attached immediately
rc run --name work -- claude # …with a chosen name
rc ls                     # list sessions
rc attach work            # reattach (Ctrl+\ detaches; session keeps running)
rc stop work              # stop a session
rc status                 # readable state: daemon, tunnel, E2EE, device, expiry
rc verify                 # prove the encryption (local/tunnel/device levels)
rc on                     # enable remote access from iPhone (optional)
rc pair                   # pair your iPhone first time (QR by default)
rc off                    # disable remote access instantly
```

`rc` with no arguments opens a small dashboard on a terminal:
live state, your sessions, and one-key actions (attach, new,
pair, verify, revoke, on/off, setup). Everything it does is the
same commands above.

<!-- Screenshot placeholder (owner to provide):
     docs/screenshots/dashboard.png — the Mac dashboard
![rc dashboard](docs/screenshots/dashboard.png) -->

Replace any bare command with `rc run --`: `rc run -- codex`,
`rc run -- claude`, `rc run -- zsh`, `rc run -- python train.py`. The child runs in
its own detached *keeper* process with a real PTY, so closing
iTerm2, killing the attach client, or restarting the daemon
never kills your agent. Only `rc stop` (or the command exiting)
ends it.

## Remote access from iPhone (optional)

One-time setup (your own Cloudflare account; a DNS zone on
Cloudflare is required — account login in the browser cannot be
bypassed or automated away):

```sh
rc setup --public-url https://rc.example.com --create-tunnel
```

`--create-tunnel` runs the official cloudflared steps (login if
needed, create/reuse the tunnel, DNS route) and writes the
config; remote exposure stays **off** until you turn it on:

```sh
rc restart       # pick up the new config if the daemon is already running
rc on            # starts daemon if needed + tunnel, verifies it, 24h TTL default
rc pair          # scan the QR from iPhone, Add to Home Screen
rc verify        # optional: evidence report (local crypto / tunnel / phone)
rc off           # suspends remote access (device stays paired); sessions keep running
```

Semantics, plainly:

- **Pair once.** `rc pair` enrolls your single phone; the
  pairing survives on/off cycles.
- **`rc off` suspends.** Access closes and rc's own tunnel
  stops at once; the pairing and your session shares are
  kept. The next `rc on` re-enables exposure and the phone
  reconnects without re-pairing.
- **Revoke forgets.** `rc revoke` (dashboard `R`, or
  `rc off --revoke`) destroys the pairing immediately and
  permanently, even while suspended. The phone must pair
  again to return.
- Exposure never survives a daemon restart or reboot: every
  start begins OFF.

Managed mode is `tunnel_mode=managed` in the config: already
have a tunnel? Reuse it with `--tunnel managed --tunnel-config
/path/to/cloudflared.yml`, or run your own tunnel in
`--tunnel external` mode pointed at the printed `e2ee_listen`
target. Cloudflare Tunnel is free; you only pay for a domain
if you don't already own one. See `examples/`.

The phone opens the **verifier** (`https://rc-term.github.io/rc/`),
not the tunnel URL: a tiny static bootstrap page verifies the
Mac-signed bundle before running it. **Trust assumption, stated
plainly:** the machine hosting the verifier must deliver it
honestly — a compromised verifier origin can defeat the phone
client. `*.github.io` project sites share one browser origin
per account, so keep the hosting account single-purpose (the
official `rc-term` org is) or bind a dedicated custom domain.

<!-- Screenshot placeholder (owner to provide):
     docs/screenshots/iphone-terminal.png — terminal on iPhone
![rc on iPhone](docs/screenshots/iphone-terminal.png) -->

## How it works (30 seconds)

- `rc run` spawns one detached **keeper** per session: it owns
  the PTY and the child process, forever, independent of every
  client and of the daemon. Each keeper is its own failure domain.
  A host reboot ends keepers and their children; there is no
  checkpoint/restore of a running process.
- Your terminal attaches directly to the keeper (raw passthrough;
  iTerm2 still renders, selects, scrolls).
- The optional daemon never owns sessions. It discovers keepers,
  authenticates your paired phone, and proxies **E2EE ciphertext**
  (Noise protocol, pinned Mac identity, signed bundle) through
  the tunnel. Cloudflare — and any relay — can carry ciphertext
  and metadata, never terminal plaintext.
- `rc on`/`rc off` only toggle that encrypted path (suspend
  semantics above); local sessions are unaffected either way.

More detail: [SECURITY.md](SECURITY.md) (threat model),
[NATIVE.md](NATIVE.md) (runtime design), [PLAN.md](PLAN.md).

## Security validation

Measured evidence behind the claims above (details in
[SECURITY.md](SECURITY.md)):

- CI on every push: vet, unit + race test suites,
  `govulncheck`, the black-box PTY onboarding harness
  (isolated instances, real interactive input), and the
  browser E2EE/ANSI harnesses.
- Live boundary capture during physical acceptance: with a
  synthetic canary sent from the phone and echoed locally,
  a tap at the loopback RC↔cloudflared boundary (after
  Cloudflare TLS termination) showed the canary 0 times in
  raw bytes and 0 times after TCP reassembly and WebSocket
  unmasking, across 2395 payload bytes in both directions.
  The scanner itself was validated against a synthetic
  positive control (masked frames, reordered segments).
- Phone channel: daemon counters in the same window showed
  one authenticated client carrying bidirectional encrypted
  traffic (counters are instantaneous: a backgrounded phone
  app legitimately reads as disconnected).
- Deployed bootstrap: the GitHub Pages `boot.js` is
  byte-identical to the reviewed source (SHA-256 verified
  after deploy).

None of this removes the verifier-hosting trust assumption
stated above, and no claim here survives compromise of your
own Mac or phone.

## Troubleshooting

- **`rc on` fails / tunnel not running:** `rc doctor` validates
  the cloudflared binary and tunnel config. Common causes:
  cloudflared not installed, config not `0600`, ingress not
  pointing at `e2ee_listen` (external mode).
- **iPhone can't connect:** `rc status` shows exposure + tunnel
  state in plain words; `rc verify` separates local/tunnel/phone.
  Re-pair with `rc pair` after revoking a device.
- **Session missing from `rc ls`:** it exited, or was stopped
  with `rc stop`. Keepers are never auto-restarted.
- **Rebuild/check:** `make check` (vet + tests + race). Browser
  harnesses: `make browser-test` and
  `python3 tools/e2ee_browser_test.py` (need local Chrome).

## Platforms

macOS (Apple Silicon) is the tested platform, including the
launchd installer. Linux builds and runs (keeper/PTY path
shared; install is manual). Windows is not supported.

Known terminal limits: local and remote input are shared
(typing on both at once can interleave), no split panes (by
design), remote rendering is a VT subset (no rewrap on resize,
no graphics), offline local
use is unaffected by any of the remote limits.

## License

Copyright 2026 Gabriele Mastrapasqua. Apache License 2.0 —
see [LICENSE](LICENSE). Third-party notices in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
Security reports: see [SECURITY.md](SECURITY.md#reporting-vulnerabilities).
