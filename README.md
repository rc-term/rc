# rc

`rc` is a small, self-hosted persistent runtime for interactive terminal
applications — especially AI coding agents such as Pi, OpenCode, Codex, Claude
Code, Hermes or any other CLI. Wrap any command with `rc run -- <command>` and
it keeps running in its own detached keeper process when you detach, close the
terminal, or lose the connection; reattach any time, and follow and steer the
same session from an iPhone over an encrypted channel — without tying you to
an agent vendor, model, provider or subscription. No telemetry, no LLM tokens,
no automatic remote updates. RC is a single self-contained Go binary: no tmux,
no Node.js, no mandatory cloud service, and local sessions work fully offline.

## Quick Start (macOS)

**Requirements**

- macOS (Apple Silicon tested; macOS 26.5, arm64)
- Go **1.24 or newer** (tested with Go 1.27.5) — install from <https://go.dev/dl/>
  or `brew install go`
- Optional for remote access: Cloudflare Tunnel (external, convenient) or a
  user-managed OpenSSH reverse forward + TLS certificate (see
  [Remote connectivity](#remote-connectivity)). `rc` has no built-in tunnel
  supervisor and works fully without any tunnel.
- Optional for QR pairing display: `qrencode` (`brew install qrencode`) —
  `rc pair --qr` works without it; it just cannot draw the code.

No npm, Node.js, frontend framework, database, Docker or CDN is required. The
whole UI is embedded in the Go binary.

**Build, install, run, pair**

```sh
go build -trimpath -o rc .
./rc install
rc run opencode
rc pair
rc pair --qr
```

`./rc install` installs `~/.local/bin/rc` plus the LaunchAgent and starts the
daemon. `rc run opencode` works the same for `codex`, `pi`, `claude`, ….
`rc pair --qr` additionally prints a scannable QR code (needs the optional
`qrencode`, see Requirements).

`rc install` prints a `PATH` hint if `~/.local/bin` is not in your shell path.
`rc run -- muse` (or any command) launches it in a real PTY owned by a detached
per-session keeper, shares the session with the daemon when it is running, and
attaches your terminal immediately — the local experience is unchanged. Detach
with `Ctrl+\` and the agent keeps running; closing the terminal window, killing
the client, or restarting the daemon never terminates it. On the iPhone, open
the `rc pair` link in Safari, enroll the
device, and use **Share → Add to Home Screen**. If `rc pair` prints an
`http://127.0.0.1` link it works on the Mac; for cellular access configure the
remote transport below first.

Check everything with `rc doctor`, and see `make help` for local shortcuts.

## Local usage

```text
rc install                     install binary + LaunchAgent, start daemon
rc uninstall [--purge]         remove LaunchAgent + binary (keep ~/.rc unless --purge)
rc start | stop | restart      control the installed launchd daemon
rc status                      daemon, sockets, shared sessions, devices
rc doctor                      permissions, keeper runtime dir, config, TLS, launchd checks
rc daemon                      run daemon in foreground (debug/development)

rc run [--name NAME] [--detach] -- <command> [args...]
                               run command under a detached keeper (real PTY), share it, attach
rc ls | list | discover        list local keeper sessions (name, pid, command, cwd, state)
rc attach [<session>|<id-prefix>|<pid>]
                               attach locally (interactive selection when ambiguous, on a TTY)
rc attach --pid <pid>          attach by managed child PID of an rc session
rc stop <session>              stop one keeper session (bare `rc stop` stops the daemon)
rc share <session>             share a session with the remote daemon
rc unshare <session>           stop sharing a session
rc on [--ttl DUR] [--read-only] enable remote access (alias: expose on)
rc off                         revoke all devices, clear shares and close streams
                               (managed sessions keep running)

rc pair [--qr] [--replace]     create a single-use enrollment link (5 minutes; --qr needs optional qrencode)
rc devices                     list paired devices, last seen, expiry
rc revoke <id-or-prefix>       revoke one device immediately
```

`rc run` launches the command directly (original argv, no shell wrapper) in its
own PTY, preserving your current working directory and environment; the session
name defaults to the current directory or command name. It resolves the command
with your current `PATH`. `--detach` creates and shares the session without
attaching. `rc attach` reattaches your terminal to a running keeper with raw
passthrough — iTerm2 or your terminal keeps doing rendering, selection,
scrolling and clipboard natively; there is no full-screen wrapper and no
prefix-key scheme. Detach is `Ctrl+\` (also distinct from `Ctrl+C` and from
exiting the program). `rc attach <pid>` / `--pid` only ever matches PIDs of
rc-managed sessions — arbitrary existing processes cannot be attached.
`rc ls` lists keeper sessions with shared status without sharing anything;
sessions reach the phone only after an explicit `rc share` (which `rc run`
does automatically when the daemon is running).

Each session is one detached keeper process (failure domain = that session
only): killing the daemon, the client, the tunnel, or one keeper never affects
the others. Keeper survival means the *process* keeps running — if a keeper
itself is killed, its child does not survive, and nothing survives an OS
reboot. There is no checkpoint/restore of process memory. See `NATIVE.md` for
the full design, ownership model, and measured footprint.

### Everyday sessions: creating, detaching, reconnecting

The normal workflow is to wrap any CLI with `rc run` and share explicitly:

```sh
# start, attached immediately (replace the bare command name)
rc run --name myapp -- muse
# detach with Ctrl+\ — the agent keeps running

# later, from any terminal:
rc ls
rc attach myapp        # or: rc attach <id-prefix> / rc attach <child-pid>

# share with the remote daemon (local command; `rc run` also shares automatically when the daemon is running)
rc share myapp
rc list
rc unshare myapp
rc stop myapp          # stop the keeper + child (exact session only)
```

Multiple projects then look like `rc attach myapp`, `rc attach notes`, with one
dashboard on the phone. Local sessions work with no daemon, no tunnel and no
network at all: `rc run`, `rc ls`, `rc attach`, `rc stop` are purely local.

State lives in `~/.rc` (mode `0700`): `config.json` and `state.json` are `0600`;
the local admin socket `~/.rc/rc.sock` is `0600`; logs go to `~/.rc/daemon.log`
(launchd `Umask 077`). `RC_HOME` and `RC_BIN_DIR` override the data and binary
directories for testing or advanced setups.

## Device pairing and authentication

1. On the Mac run `rc pair`. It prints a high-entropy, single-use enrollment link
   valid for **5 minutes**, of the form `/pair/<capability>#<secret>.<macPub>`: the
   capability in the path lets the server gate the enrollment page, and the
   enrollment secret in the URL fragment never appears in a URL path, query
   string or log: the pair page reads it from the fragment, removes it from
   the address bar/history, and sends it exactly once in the enrollment POST
   body over the configured TLS transport — the same trust boundary as every
   later authenticated request. The fragment also carries this Mac's Ed25519
   identity public key: `rc pair` prints its fingerprint on the terminal, and
   the pair page verifies the server's enrollment signature against it before
   accepting the session (endpoint substitution at pairing time is detected).
   E2EE mode requires a browser with WebCrypto Ed25519/X25519 support
   (Safari/iOS 17+); older browsers fail closed at the verifier.
   Redeeming the link (or its expiry) permanently
   invalidates both parts, and every invalid, expired, fabricated or consumed
   link produces the same generic `404 Not Found` page.
   `rc pair --qr` additionally prints a scannable QR code when the optional
   `qrencode` tool is installed; without it, the command prints a hint and the
   link still works.
2. Open the link on the iPhone. The page immediately removes both the
   capability and the fragment secret from the address bar and history entry,
   asks for a device name and posts the secret once to the capability-scoped
   enrollment route. Opening or previewing the link (GET/HEAD) never uses it
   up; only a successful enrollment consumes it.

**Authenticated-only UI:** to anyone without a paired-device cookie, the
public URL itself is indistinguishable from an empty host — the root, app
assets, manifest and icons all return the same generic `404 Not Found` with
no redirect and no identifying metadata. That reduced discoverability is a
complement to, not a replacement for, authentication: security still rests
entirely on the pairing secret, the device cookie, revocation and expiry.
Two infrastructure caveats. First, the capability travels in the URL path,
so a reverse proxy or tunnel daemon that logs full request paths on your own
machine can see a (single-use, 5-minute) capability in its logs; it is useless
after enrollment or expiry. Second, the fragment secret is sent once in the
enrollment POST body: in tunnel mode the TLS-terminating edge sees that one
request body (just as it sees the device cookie on later requests), and in
certificate-free proxy mode it crosses the same-machine loopback hop in plain
HTTP. rc never logs the secret and it never appears in any URL, but rc cannot
control external proxy/edge body logging — the terminating edge is trusted for
that single enrollment request. Protect tunnel/proxy logs accordingly;
enrollment links expire in 5 minutes, and devices are managed with
`rc devices`/`rc revoke`.
3. The daemon sets an opaque, persistent cookie (`HttpOnly`, `SameSite=Strict`,
   and `Secure` over HTTPS) valid for the device lifetime (default 10 days,
   configurable via `device_ttl_days`; changing the configured default applies
   to newly enrolled devices only — it does not migrate existing configuration
   values or revoke/extend credentials that were already issued). Only
   a SHA-256 hash of the token is persisted in `state.json`; the raw token exists
   only in the browser cookie. No credentials are stored in `localStorage` or
   `sessionStorage` and nothing is logged.
4. Add the page to the iPhone Home Screen (Safari Share menu). On later visits
   reopen that permanent `public_url` bookmark/Home Screen app — the
   paired-device cookie (not the one-time link) authenticates you until it
   expires or is revoked, independent of daemon/tunnel restarts and network
   changes. Notes: the one-time pair link itself can never be bookmarked or
   reused (single-use, 5 minutes, scrubbed from the address bar) — always
   save/bookmark the permanent address you land on after pairing. Brave on
   iOS offers only a bookmark (no install / Add to Home Screen); that
   bookmark of the permanent address works the same, or pair once in Safari
   if you want the Home Screen icon (each browser keeps its own pairing
   cookie, and multiple devices are supported).

**Device-bound proof of possession (`require_pop`):** during enrollment the
pair page also generates a WebCrypto P-256 key pair (private key
non-extractable, kept only in the browser's IndexedDB) and registers the
public key with the device. From then on, every API request — session list,
snapshots, the live stream, paste/keys — is signed with that key over a
server-issued single-use challenge, so a stolen cookie alone grants nothing.
This is enforced automatically for devices that registered a key, and for
**all** devices when `require_pop: true` is set in `~/.rc/config.json` (then
enrollment without a key is rejected; there is no cookie-only fallback and
no silent downgrade). Legacy V1 devices have no registered key: with
`require_pop` on they stop working until revoked and re-paired — that is
intentional and fail-closed; `rc doctor` reports both the mode and the
number of legacy cookie-only devices. One browser profile holds one device
key (the most recent enrollment); pairing another device from the same
browser reuses that key — revoke the superseded device on the Mac. If you
clear browser storage (or the browser evicts it), the device key is gone
and cannot be recovered: revoke
the device on the Mac (`rc devices`, `rc revoke`) and pair again. PoP proves
key possession; it does not encrypt payloads — see the trust-model notes
under Remote connectivity for what each transport does and does not protect.

Multiple independent devices are supported. `rc devices` shows paired devices,
last-seen time and expiry; `rc revoke <id-or-prefix>` removes one device and
**immediately closes its active SSE streams** so no further output or input is
accepted. `rc off` revokes all devices, clears shared sessions and pending
enrollment codes, and disables direct exposure (gate, live direct
connections and PCP mappings); running keeper sessions are never touched.

**Face ID / Touch ID / passkeys:** WebAuthn/passkeys were evaluated but are not
implemented in this release. Implementing WebAuthn correctly without adding a
framework would add disproportionate protocol complexity; a partial implementation
would be worse than none. The current design instead uses a single-use enrollment
link plus a persistent device cookie protected by the browser and phone passcode
/ biometric lock. Do not build custom biometric authentication; passkeys are a
possible future enhancement. The server never receives biometric data.

The local Mac administration API is only on the user-owned Unix socket with
filesystem permissions `0700`/`0600`; it is not exposed on the HTTP listener.
The web API never exposes device/pair/share administration endpoints.

## PWA and mobile UX

- Mobile-first layout for iPhone portrait and landscape (320–390 CSS px
  first); native light/dark CSS (`prefers-color-scheme`); installable Home
  Screen metadata/manifest/icons. The session screen is edge-to-edge: one
  compact header (back, session name, connection indicator, `⋯` menu), the
  terminal filling almost all remaining space, and a single-line composer.
  The `⋯` menu holds Follow, Wrap, font size (A−/A+), the copy actions below,
  Refresh, a reading-only mode that hides the composer, and session info
  (dimensions, updated time, paste mode). The header and composer are fixed
  bars that stay visible in both views (compact buttons; the page itself
  never scrolls).
- Terminal output is keeper-rendered snapshot text (`<pre>`), selectable/copyable.
  ANSI styling from the terminal (standard/bright, 256-color and truecolor,
  bold, dim, italic, underline, inverse — e.g. agent prompts, syntax
  highlighting and Git diffs) is rendered with a small safe client-side
  parser: terminal bytes are treated as untrusted text, styled via text
  nodes only, and unsupported sequences (OSC, hyperlinks, clipboard
  operations) are dropped; beyond a segment bound it falls back to plain
  text. Copying is in the `⋯` menu: **Copy to end** freezes the current
  snapshot in memory as tappable lines (live output keeps streaming to the
  session in the background, but the frozen view does not change, so native
  long-press selection and scrolling stay stable even during streaming;
  every tap selects from that line to the end of the buffer — tap once on a
  recap title, tap again anywhere to move the start, always to the end —
  then Copy to end/Copy all, or long-press text for a manual selection;
  **Exit** resumes live output and Follow). **Copy last 200 lines** and
  **Copy entire buffer** copy plain text with styling stripped and no
  display wrapping, and the confirmation names the exact line range copied
  (there is no agent-specific turn detection, so nothing is silently
  truncated or misattributed). Frozen state is memory-only and is cleared on
  session switch, reconnect and auth failure. With Wrap
  on, phone-width viewports soft-wrap snapshot lines instead of requiring
  horizontal scrolling; Wrap off restores exact pane columns (with
  horizontal scrolling).
- **Follow is on by default** whenever a session opens and lands on the
  latest output. While it is on, every snapshot keeps the latest output
  visible. Follow suspends only when you deliberately scroll up (or select
  text); programmatic updates, reconnects and resizes never silently turn it
  off or move you to the middle of the history. While suspended, your reading
  position is preserved across new snapshots and reconnects, and a small
  **↓ Latest** chip appears; tapping it resumes Follow at the bottom. The
  menu **Refresh** forces a reconnect without discarding an unsent draft or
  your reading position. While a text selection is active, new snapshots are
  held and applied when the selection collapses, so reading/copying is not
  disrupted. With Wrap on, long decorative separator lines are clamped for
  display and runs of blank lines collapse (raw snapshot and copies stay
  verbatim; Wrap off shows exact columns). A **stale** chip and dimmed
  terminal appear on disconnect.
- The **Sessions** dashboard lists explicitly shared sessions with name,
  current command and recent-activity indicators (recent output activity only;
  inactivity never implies completion) and auto-refreshes as sessions are
  shared or unshared. Opening a session preserves its draft, scroll position
  and viewing preferences (wrap, font size via **A−/A+**) in memory.
- The composer is a single line by default and auto-expands for long pasted
  reports. **Send** sits next to **Enter** and a compact **Keys** toggle:
  Send pastes then submits as one ordered action with partial-failure
  reporting; **Enter** submits separately; **Paste** (in the Keys row) sends
  literal text without Enter. Esc, Ctrl+C, Tab and arrow keys live in the
  expandable Keys row. Multiline paste requires the target application to enable
  bracketed paste; otherwise it is refused (`409`) rather than risking accidental
  submission. CR and NUL are rejected. Bracketed-paste markers inside
  pasted text are refused at the server, backend and keeper, so a paste
  can never break out of its frame into keystrokes.
- Feedback distinguishes accepted (`Pasted without submitting`), rejected (server
  error message) and uncertain delivery (network failure: *check the terminal
  before retrying; input was not auto-retried*). The composer text is preserved
  across ordinary reconnects and cleared only after a successful paste. Input is
  never automatically replayed.
- No service worker is registered: terminal output, authentication responses,
  credentials and API data are never cached by a service worker. All responses
  use `Cache-Control: no-store`.
- Web APIs used: Fetch (including authenticated streaming SSE responses),
  Clipboard, Page Visibility, Selection, IndexedDB (device key only),
  `crypto.randomUUID`/`getRandomValues` (for optional idempotency request ids).

**Snapshot limitations:** the remote view is a keeper-side terminal
emulator snapshot (last 2000 rows and 256 KiB by default, tail preserved),
not a raw byte stream: a real VT emulator in each keeper tracks cursor
movement, alternate screen, erase and wide characters, and renders
SGR-styled text for the phone. There is no line-rewrap on resize, ZWJ
emoji are treated per codepoint, and there is no graphics/sixel support.
Local attachment is unaffected — it is raw passthrough to your terminal.
Snapshot text is held to a segment bound for styled rendering;
beyond it, output falls back to plain text.

## Remote connectivity (optional, external)

`rc` is fully functional locally without any tunnel: the Mac daemon serves the
authenticated UI/API on loopback (`http://127.0.0.1:8787`) and the iPhone can
reach it on the same Mac/local setup only through a tunnel you configure yourself.
Two deployment patterns are supported; both are **optional and external to rc**:

### A. Cloudflare Tunnel Free (optional)

Cloudflare Tunnel is an external third-party service. **You must configure your
own Cloudflare account, domain, tunnel, DNS and credentials.** `rc` never creates
tunnels, registers domains, modifies DNS, starts `cloudflared`, or exposes itself
automatically. Keep all Cloudflare credentials and configuration outside this
repository. Do not commit `~/.cloudflared/` credentials or your account details.

1. **Install `cloudflared`** (external tool; `rc` does not install or update it):
   ```sh
   brew install cloudflared
   cloudflared --version
   ```
2. **Log in to your Cloudflare account** (browser opens; select `YOUR_DOMAIN`):
   ```sh
   cloudflared tunnel login
   ```
3. **Create your own tunnel** (credentials are written outside the repo, normally
   under `~/.cloudflared/`; keep that directory private):
   ```sh
   cloudflared tunnel create YOUR_TUNNEL_NAME
   ```
   Note the printed UUID and use it below as `YOUR_TUNNEL_UUID`.
4. **Associate DNS** for `rc.example.com` using **your** Cloudflare DNS (run this
   yourself; `rc` never edits DNS):
   ```sh
   cloudflared tunnel route dns YOUR_TUNNEL_NAME rc.example.com
   ```
5. **Serve rc over HTTPS on loopback for the tunnel origin.** Give `rc` a TLS
   certificate/key whose SAN covers `rc.example.com` and is trusted by
   `cloudflared`: a public certificate (e.g. Let's Encrypt via DNS-01) or a
   Cloudflare Origin CA certificate with its root CA supplied via `caPool`. Put
   paths outside the repo and keep the key `0600`. Edit `~/.rc/config.json`
   (`0600`):
   ```json
   {
     "listen": "127.0.0.1:8787",
     "public_url": "https://rc.example.com",
     "tls_listen": "127.0.0.1:8788",
     "tls_cert": "/path/to/YOUR_FULLCHAIN.pem",
     "tls_key": "/path/to/YOUR_PRIVKEY.pem",
     "public_hosts": ["rc.example.com"]
   }
   ```
   Then `rc restart` and `rc doctor` (certificate/host coverage must pass).
6. **Cloudflare Tunnel ingress** in `~/.cloudflared/config.yml` (outside repo,
   `0600`); point the **HTTPS origin** at rc's TLS loopback listener. Replace
   `/path/to/...` with your own paths and `YOUR_TUNNEL_UUID` with your tunnel UUID:
   ```yaml
   tunnel: YOUR_TUNNEL_UUID
   credentials-file: /path/to/YOUR_CLOUDFLARED_CREDENTIALS.json
   ingress:
     - hostname: rc.example.com
       service: https://127.0.0.1:8788
       originRequest:
         originServerName: rc.example.com
         httpHostHeader: rc.example.com
         # If using Cloudflare Origin CA, point caPool at its root certificate:
         # caPool: /path/to/YOUR_ORIGIN_CA_ROOT.pem
     - service: http_status:404
   ```
   `originServerName` controls certificate/SNI verification; `httpHostHeader`
   pins the Host header sent to rc. **Set `httpHostHeader` to the public host and
   port when the public URL has a non-default port** (for example
   `rc.example.com:8443` for `https://rc.example.com:8443`) so `Host` and the
   browser `Origin` agree exactly; rc rejects mismatches (fail closed).
   Do not use `noTLSVerify`; configure `caPool` or a publicly trusted certificate
   instead. Browser requests reach rc via HTTPS, so rc sets `Secure` cookies and
   HSTS and validates `Origin: https://rc.example.com` and the Host allowlist.
   The ingress must target the verified HTTPS loopback origin
   (`service: https://127.0.0.1:8788`): pointing `cloudflared` at rc's plain
   HTTP listener fails closed, and when a remote TLS listener is configured
   that plain listener is not bound at all. There is no certificate-free
   proxy mode: TLS always terminates on this machine, `Secure` cookies/HSTS/
   Origin checks never depend on forwarded headers. (Configs from older rc
   versions carrying `"reverse_proxy": true` no longer load — see
   "Upgrading from earlier rc versions" below.) After connecting, verify
   `https://rc.example.com/` answers over valid TLS with no warnings (a
   generic `404 Not Found` before pairing is expected — only a live
   `rc pair` link serves the enrollment page) and, on the origin, that TLS,
   `Host`, `Origin` and the certificate SAN all agree. See
   [SECURITY.md](SECURITY.md) for the trust rationale.
7. **Validate** before exposing anything widely:
   ```sh
   cloudflared tunnel ingress validate
   cloudflared tunnel ingress rule https://rc.example.com
   cloudflared tunnel run YOUR_TUNNEL_NAME
   curl -sSI https://rc.example.com/
   rc pair
   ```
   The `curl` check must validate TLS (never use `-k`); without a paired
   cookie rc answers with a generic `404 Not Found`, which is expected. The
   recommended lifecycle is this foreground process: leave
   `cloudflared tunnel run` running in its terminal while you use rc remotely,
   and **Ctrl+C stops it** (the tunnel simply stays down until you run it
   again). The optional persistent LaunchAgent in step 9 is an advanced
   alternative for unattended always-on operation. Stopping the tunnel does not
   affect rc, its sessions or paired devices; restarting the tunnel needs no
   re-pairing, and enrollment links simply expire after 5 minutes whether or
   not the tunnel is up. Open the `rc pair` link on the iPhone. Keep `rc`
   device authentication enabled; Cloudflare Tunnel alone does not replace
   rc's pairing/cookie auth.
8. **Cloudflare Access (recommended additional edge gate)**: in your Cloudflare
   dashboard, go to **Zero Trust → Access → Applications → Add a self-hosted
   application** for `rc.example.com`; add a policy allowing only your identity
   (e.g. `YOUR_EMAIL` or your SSO group) with MFA, and save. Verify an
   unauthenticated request to `https://rc.example.com/` redirects to the
   Cloudflare Access login at the edge (rc itself simply answers with a
   generic `404 Not Found` and exposes no login page). Access is optional and independent; rc still requires
   its own paired device cookie, and Access availability depends on Cloudflare's
   account terms. Do not put personal email/domain/tunnel UUID constants in this
   repository or your application config examples.
9. **Optional advanced: persistent macOS service for `cloudflared`**
   (external; do not add this to `rc install`). Only needed if you want the
   tunnel up unattended without a terminal; the foreground
   `cloudflared tunnel run` from step 7 remains the recommended workflow.
   Prefer a user LaunchAgent (no sudo), for example create
   `~/Library/LaunchAgents/com.cloudflare.cloudflared.plist` with your paths:
   ```xml
   <?xml version="1.0" encoding="UTF-8"?>
   <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
   <plist version="1.0">
   <dict>
     <key>Label</key><string>com.cloudflare.cloudflared</string>
     <key>ProgramArguments</key>
     <array>
       <string>/opt/homebrew/bin/cloudflared</string>
       <string>tunnel</string>
       <string>--config</string>
       <string>/path/to/YOUR_CLOUDFLARED_CONFIG.yml</string>
       <string>run</string>
       <string>YOUR_TUNNEL_NAME</string>
     </array>
     <key>RunAtLoad</key><true/>
     <key>KeepAlive</key><true/>
     <key>StandardOutPath</key><string>/path/to/YOUR_CLOUDFLARED_LOG</string>
     <key>StandardErrorPath</key><string>/path/to/YOUR_CLOUDFLARED_LOG</string>
   </dict>
   </plist>
   ```
   ```sh
   launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.cloudflare.cloudflared.plist
   launchctl print gui/$(id -u)/com.cloudflare.cloudflared
   cloudflared tunnel info YOUR_TUNNEL_NAME
   ```
   Alternatively use Cloudflare's own `cloudflared service install` flow if you
   accept its system-wide/service requirements. Cloudflare Tunnel is completely
   independent of `rc`; `rc uninstall` does not remove `cloudflared`, its
   LaunchAgent, tunnel, DNS records or Cloudflare account resources.

**Trust model note:** in Cloudflare Tunnel mode, Cloudflare terminates the
browser's public TLS at the Cloudflare edge and can observe HTTP traffic and
connection metadata. Cloudflare is therefore trusted for the edge in this mode;
`cloudflared`↔Mac HTTPS origin traffic is additionally TLS-protected with
certificate verification. Setting `require_pop` (see Device pairing) stops a
stolen cookie from being replayed and binds pairing to this Mac's identity,
but it does **not** hide payloads from the terminating edge and cannot stop
the edge from tampering with the delivered JavaScript: do not carry
confidential sessions over a TLS-terminating relay. If you require a
transport where the forwarding relay cannot see plaintext, use the OpenSSH
pattern below (the relay forwards only end-to-end TLS ciphertext).
`rc` remains fully functional without Cloudflare.

### B. External OpenSSH reverse forwarding (self-hosted alternative)

For users who prefer not to route through Cloudflare, use OpenSSH externally to
forward a relay port to rc's loopback HTTPS listener. `rc` does **not** run or
supervise `ssh`; it only serves the TLS origin. You own the relay, DNS,
certificate and SSH service lifecycle.

```text
iPhone Safari ──HTTPS/TLS 1.3──▶ relay:8443 (sshd)
                                      │  SSH reverse TCP forward (opaque bytes)
                                      ▼
                              Mac 127.0.0.1:8788 (rc TLS listener)
                                      │
                                      ▼
                              rc API + embedded UI
```

Run `ssh` from your user account or under your own LaunchAgent, for example:

```sh
ssh -N -T \
  -o BatchMode=yes \
  -o ExitOnForwardFailure=yes \
  -o StrictHostKeyChecking=yes \
  -o ServerAliveInterval=15 -o ServerAliveCountMax=3 \
  -o IdentitiesOnly=yes -i /path/to/YOUR_SSH_KEY \
  -o UserKnownHostsFile=/path/to/YOUR_KNOWN_HOSTS \
  -R 0.0.0.0:8443:127.0.0.1:8788 \
  YOUR_SSH_USER@relay.example.com
```

`rc` itself always binds loopback (`127.0.0.1`/`::1`); there are no inbound ports
on the Mac and no router port forwarding. The relay's `sshd` forwards raw TCP
bytes; TLS terminates on the Mac, so the relay sees only encrypted TLS and cannot
replace the frontend. Verify the relay host-key fingerprint out-of-band before
trusting `known_hosts`; never disable `StrictHostKeyChecking`. Configure your
`sshd` with `AllowTcpForwarding yes` and `GatewayPorts clientspecified`, restrict
the relay account/key and firewall, and expose only the chosen relay port.

**What you need**

1. **Self-hosted relay**: a Linux/BSD VPS or home server reachable by the Mac
   over SSH, with a DNS name (`rc.example.com`) pointing to it.
2. **TLS certificate for the Mac listener**: certificate/key whose SAN covers
   `rc.example.com` and is trusted by the iPhone — public CA via DNS-01 (no
   inbound port 80 on the Mac) or a private CA installed/trusted on the iPhone.
   Paths are outside the repo; the key must be a regular file owned by you with
   no group/world bits (e.g. `0600`); rc refuses symlinks, loose permissions,
   expired certificates or host-name mismatches. Never disable verification.
   Two supported ways to obtain the pair: (a) rc's local CA —
   `rc ca init <hostname>`, install the generated profile on the iPhone and
   enable full trust (Settings → General → About → Certificate Trust
   Settings), then `rc ca issue <hostname>`; (b) a public certificate from
   an operator-run ACME client (e.g. `lego` DNS-01 with a scoped DNS token)
   — rc hot-reloads replaced cert/key files at handshakes, so renewals need
   no daemon restart and never reset the exposure gate. Embedded ACME
   (CertMagic) was evaluated and deferred: it adds ~11 MB and a
   multi-module dependency graph for a single-hostname tool; revisit only
   if the external renewal dance proves painful.
3. **SSH access**: key for the Mac client (`0600`) and the relay host key in
   `known_hosts` (verify the fingerprint out-of-band, or connect once with `ssh`
   after verifying it; `ssh-keyscan` only after verifying the fingerprint).
4. **Config on the Mac**: edit `~/.rc/config.json` (`0600`), then `rc restart`
   and `rc doctor`. Example:
   ```json
   {
     "listen": "127.0.0.1:8787",
     "public_url": "https://rc.example.com:8443",
     "tls_listen": "127.0.0.1:8788",
     "tls_cert": "/path/to/YOUR_FULLCHAIN.pem",
     "tls_key": "/path/to/YOUR_PRIVKEY.pem",
     "public_hosts": ["rc.example.com"],
     "poll_interval": "350ms",
     "max_lines": 2000,
     "max_bytes": 262144,
     "max_clients": 8,
     "device_ttl_days": 10,
     "require_pop": true,
     "max_connections": 64
   }
   ```

   With `require_pop: true` every API request must be signed by the paired
   device's key (see Device pairing); pair devices **after** enabling it (or
   revoke and re-pair older ones). `rc doctor` confirms the mode.
   Every non-loopback `public_hosts` entry requires an `https` `public_url` with
   local `tls_listen`/cert/key. Unknown config fields fail closed.
5. Run `rc pair`; the link uses `https://rc.example.com:8443/pair/<capability>#<secret>.<macPub>`.
   Open it on the iPhone over Wi-Fi or cellular.

To keep the external `ssh` command alive across reboots, wrap it in your own
user LaunchAgent (RunAtLoad/KeepAlive) or another supervisor; `rc install` only
manages the rc daemon. `rc status` reports the daemon/shared sessions/devices, not
the external `ssh` process; monitor your own LaunchAgent/SSH logs.

**Deployment assumptions and limits**

- You are responsible for relay, SSH service, DNS, firewall and certificate
  renewal. The relay is trusted for availability; it is not trusted for plaintext
  because TLS terminates on the Mac.
- Alternatives: (A) Cloudflare Tunnel — external and convenient, but the edge
  terminates TLS, so it is trusted with plaintext and delivered JS; not for
  confidential sessions; (B) external OpenSSH reverse forwarding + TLS on Mac —
  relay sees only TLS ciphertext, requires reachable SSH relay and your own
  service supervision; this is the recommended confidential deployment,
  especially combined with `require_pop`; (C) custom transparent TCP/TLS relay
  — rejected (more code and TLS-termination/relay trust risk); (D) WireGuard —
  mature system VPN, not built in. Web Crypto application-layer *encryption*
  on top of TLS was rejected as custom-protocol risk; device-bound PoP
  *signing* (no payload encryption) is implemented instead — see Device pairing.
- Local HTTP (`127.0.0.1:8787`) exists only in local-only mode (no remote TLS
  listener configured); it accepts loopback Host names only and is never
  bound when `tls_listen`/`direct_listen` is configured, so there is no
  ungated parallel web server and no non-Secure cookie path in remote
  deployments. Never forward it through a tunnel or bind it to a LAN
  interface. Remote patterns target the loopback HTTPS listener or the
  gated `direct_listen` TLS listener (section C below).

### C. Direct to the Mac (zero infrastructure): IPv6 or forwarded IPv4

No relay at all: TLS terminates on the Mac and the phone connects straight
to it. Two sub-cases, same gated listener mechanism:

- **IPv6-direct:** `direct_listen` binds `[::]` (all IPv6 interfaces) or one
  global IPv6 address. Works from IPv6-capable client networks (including
  NAT64/DNS64 mobile networks, where AAAA names resolve natively). An
  IPv4-only client network can **never** reach an IPv6-only server directly
  — that case needs a relay (pattern B or section D).
- **Forwarded IPv4 (e.g. MAP-E):** `direct_listen` binds the Mac's LAN IPv4
  address, and the router forwards one WAN port from your assigned block to
  it. Configure the forward manually in the router UI, or opt in to PCP
  (below) and let rc request a temporary mapping. UPnP is never used.

`direct_listen` requires `tls_cert`/`tls_key`, an `https` `public_url` whose
host is in `public_hosts`, `require_pop: true` and `max_devices: 1` (the same
single-owner invariants as every remote listener), and it is mutually
exclusive with `tls_listen`. Crucially, the listener socket is **closed at
every daemon start** and exposure is off until you run `rc expose on`;
`rc expose off` closes the socket and live keep-alive connections/SSE
streams immediately. Nothing is exposed automatically after a reboot.
`tls_listen` behind a relay/SSH tunnel follows the identical lifecycle:
starting the connector alone exposes nothing while exposure is off.

**Temporary exposure:** `rc expose on --ttl 8h` auto-disables at the deadline
(server-enforced; omitting `--ttl` defaults to 4 hours and the maximum is
24 hours — there is no indefinite window; live connections are closed
immediately at expiry). Add `--read-only` (`rc expose on --read-only`) for a
monitoring-only window where the server refuses paste/keys outright. A
manual `rc expose off` or a fresh `rc expose on` supersedes the timer.

**Dual-stack:** add `"direct_listen_v4": "192.168.1.50:8443"` (the Mac's LAN
IPv4) next to `direct_listen` on the **same port**; both listeners share the
one exposure gate, so either family works from whichever network the phone
is on. An IPv4-only configuration (only `direct_listen_v4`) is also accepted.

**Automatic router mappings (PCP, opt-in):** with `"pcp_enabled": true`,
`rc expose on` also asks the default gateway (UDP 5351, RFC 6887 MAP) for
temporary mappings/pinholes for the configured listeners — requested
lifetimes capped at 30 minutes, renewed while exposed, deleted on
`rc expose off`, and auto-expiring server-side after a crash. Nothing is
requested while exposure is off, at daemon startup, or after reboot. PCP
replies are sanity-checked before use; if the gateway assigns a different
port, `rc status`/`rc doctor` show the assigned tuple and `public_url` must
be aligned to it. Probe first with `rc net --pcp` (read-only ANNOUNCE; it
cannot create mappings). UPnP is deliberately not supported, and NAT-PMP
fallback is deferred until home-router probes show a NAT-PMP-only gateway.
Behind MAP-E/CGNAT a PCP mapping only works if the ISP gateway implements
MAP-aware PCP honouring your assigned port set — verify from the phone on
cellular, not from the LAN.

Example `~/.rc/config.json` additions (IPv6-direct):

```json
{
  "listen": "127.0.0.1:8787",
  "direct_listen": "[::]:8443",
  "tls_cert": "/path/to/fullchain.pem",
  "tls_key": "/path/to/key.pem",
  "public_url": "https://rc.example.com:8443",
  "public_hosts": ["rc.example.com"],
  "require_pop": true,
  "max_devices": 1
}
```

For the forwarded-IPv4 variant use `"direct_listen": "192.168.1.50:8443"`
(the Mac's LAN address) and put the router's WAN port in `public_url`.

Then:

```sh
rc restart
rc doctor
rc net
rc net --pcp
rc expose on
rc pair --qr
```

`rc net` shows which of your IPv6 addresses is stable (non-temporary) —
publish that one. macOS privacy (temporary) addresses rotate; rc's DDNS
updater only publishes stable global addresses. If your home IPv6 prefix
rotates, keep the updater running (next paragraph) or update DNS manually.

**Dynamic DNS (foreground):** while you want remote access, run `rc ddns`
in its own terminal. It watches the stable address every
`ddns.poll_interval` (default 30s) and updates only on change, with
backoff on failure. Ctrl-C stops it; nothing runs in the background.
Providers: `cloudflare` (token scoped to one zone, `Zone:DNS:Edit`),
`desec`, `duckdns`, or a generic HTTPS `webhook`. The token lives in the
0600 config file and is never printed. Add `"publish_ipv4": true` to also
publish the egress-discovered IPv4 as the A record (forwarded-IPv4 case).
The webhook receives JSON
`{"hostname": "...", "ipv4": "...", "ipv6": "..."}` containing only the
families being published on that update (omitted = unchanged), plus an
`Authorization: Bearer <token>` header when a token is configured.

Example addition:

```json
{
  "ddns": {
    "provider": "cloudflare",
    "hostname": "rc.example.com",
    "token": "your-zone-scoped-token",
    "zone_id": "your-zone-id",
    "publish_ipv4": false,
    "poll_interval": "30s"
  }
}
```

```sh
rc ddns
```

Router cooperation is yours to configure: for IPv6-direct the router's IPv6
firewall must allow inbound to the Mac (on some routers this is a single
global toggle for the whole LAN — understand the exposure before flipping
it); for forwarded IPv4 create exactly one manual forward inside your
assigned port block. The macOS firewall, if enabled, must allow rc inbound
on the chosen port.

### D. Self-hosted opaque relay (`rc relay`)

When neither direct path reaches your client (e.g. IPv4-only client network
+ IPv6-only Mac), a minimal relay you host yourself forwards raw TCP bytes:
the phone's TLS still terminates end-to-end on the Mac. The Mac dials
**out** to the relay (no inbound ports needed at home); the relay signals
each new phone connection over an authenticated, fingerprint-pinned TLS
control channel, and the Mac dials back per-connection streams. This is
the same binary as rc; no other software is required on the relay host
besides a public port. `ssh -R` (pattern B) remains a perfectly good
alternative if you already run it.

On the relay host (once; token in the environment, never in argv/logs):

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout relay-key.pem -out relay-cert.pem -days 3650 -subj "/CN=relay.example.com"
chmod 600 relay-key.pem
export RC_RELAY_TOKEN="$(openssl rand -base64 32)"
rc relay serve --public-listen 0.0.0.0:8443 --control-listen 0.0.0.0:9443 --tls-cert relay-cert.pem --tls-key relay-key.pem
```

Get the relay certificate fingerprint (pin this on the Mac):

```sh
openssl x509 -in relay-cert.pem -outform DER | shasum -a 256
```

On the Mac (foreground; Ctrl-C stops remote access; the daemon and
managed sessions keep running):

```sh
export RC_RELAY_TOKEN="$(openssl rand -base64 32)"
rc relay connect --relay relay.example.com:9443 --fingerprint 0123abcdef0123abcdef0123abcdef0123abcdef0123abcdef0123abcdef0123 --target 127.0.0.1:8788
```

Point the rc hostname's DNS (A/AAAA) at the relay host and use the public
port in `public_url` (e.g. `https://rc.example.com:8443`) with the usual
loopback TLS listener config from pattern B plus `"require_pop": true`.
The relay sees only ciphertext and connection metadata; it terminates no
TLS and logs no payloads. Rotate the token by changing the environment on
both sides and restarting both foreground processes. The connector target
must be a loopback address unless you pass `--allow-nonloopback-target`
(a LAN target would make the relay a pivot to that one service). Keep
`require_pop: true` on the Mac listener in relay deployments too: rc cannot
distinguish relay-arrived connections from local ones.

## Daily-use cheat sheet

```sh
rc run --name myapp -- opencode
rc ls
rc attach myapp
rc list
rc run --name notes -- opencode
rc pair --qr
rc pair --replace
rc expose on --ttl 8h
rc setup lan
rc expose on --ttl 8h --read-only
rc expose off
rc net
rc net --pcp
rc ca init rc.example.com
rc ddns
rc devices
rc revoke <device-id-prefix>
rc unshare myapp
rc status
rc doctor
rc restart
rc off
cloudflared tunnel --config ~/.cloudflared/config.yml run
```

Notes: `rc run --name myapp -- opencode` creates, shares and attaches in one
step; detach with `Ctrl+\`, reconnect with `rc attach myapp`. `rc off` is
the emergency stop (revokes all devices and shares and disables direct
exposure; managed sessions keep running). The last line is your external
tunnel, only if you use one.

## Security and trust model

See [SECURITY.md](SECURITY.md) for the full threat model, credential lifecycle,
transport assumptions, invariants, known limitations and security test matrix.
Key points:

- Authentication is required on every web/API route and for the app shell and
  its assets; the only exception is the capability-gated enrollment surface
  (a live single-use capability in the path plus the fragment secret), and
  everything else unauthenticated receives an identical generic `404`.
  Devices that registered a key at pairing (or all devices with
  `require_pop`) must additionally **sign every API request** with that
  device key (WebCrypto P-256, server-issued single-use challenges), so a
  stolen cookie alone cannot read or control sessions; there is no
  cookie-only fallback, no downgrade, and losing the browser key means
  revoke + re-pair.
  Authorization is re-checked against the pinned keeper session identity
  (keeper PID + start token + session ID + creation time + name) on every
  request/poll.
- Remote access is optional and external: Cloudflare Tunnel (convenient, user
  owned; Cloudflare terminates browser TLS at its edge and is trusted there) or
  your own external OpenSSH reverse forward to rc's loopback HTTPS listener
  terminating TLS on the Mac. `rc` runs no tunnel supervisor and creates/exposes
  nothing automatically; it works fully without either.
- Sessions are shared only explicitly via `rc run`, `rc share`, or persisted
  state; a recreated/renamed session is **not** silently granted access.
- Input operations are serialized per session, re-authorized immediately before
  execution, bounded in size/time and optionally deduplicated by
  `X-RC-Request-Id`; potentially executed input is never replayed.
- The daemon never owns PTYs or child processes; daemon crash/restart/
  shutdown does not terminate keeper sessions (keepers are independent
  processes). **Machine reboot** does not preserve running sessions (no
  process survives a reboot); devices, config and shares persist in
  `~/.rc` and the daemon restarts via launchd.
- Session allowlisting is not an OS sandbox: an authorized interactive terminal
  can execute arbitrary commands by design. Same-user processes are trusted.

## Advanced configuration

`~/.rc/config.json` keys (defaults): `listen` (`127.0.0.1:8787`; bound only
when no remote TLS listener is configured), `public_url`
(`http://127.0.0.1:8787`), `tls_listen`, `tls_cert`, `tls_key`, `public_hosts`,
`require_pop` (`false` for local-only mode; **mandatory `true` whenever any
remote listener — `tls_listen`, `direct_listen` or `direct_listen_v4` — is
configured**: every device must register a WebCrypto public key at enrollment
and sign every API request, reads and streaming included — no cookie-only
fallback; devices paired before enabling it must be revoked and re-paired),
`max_devices` (`1` by default; `0` = unlimited is accepted only for
local-only mode — remote listeners require exactly `1`: enrollment is
rejected at the cap, `rc pair --replace` revokes the existing device),
`direct_listen` (empty; gated non-loopback TLS listener for direct
IPv6/forwarded-IPv4 deployments — requires TLS cert/key, `require_pop`,
and explicit `rc expose on` after every daemon start; see section C),
`ddns` (null; foreground `rc ddns` updater settings: provider, hostname,
token, `zone_id`/`webhook_url`, `publish_ipv4`, `poll_interval`),
`poll_interval` (`350ms`, min 50ms), `max_lines` (`2000`, 1–10000), `max_bytes`
(`262144`, 4 KiB–1 MiB), `max_clients` (`8`, 1–64), `device_ttl_days` (`10`,
1–30), `max_connections` (`64`, ≥ max_clients). Non-loopback `public_hosts`
require an `https` `public_url` with a local TLS listener; the TLS private key must be a
regular file owned by you with no group/world permissions. Unknown fields,
overly open permissions or invalid values fail closed.

Runtime hints: `rc daemon` runs in the foreground for debugging; `RC_DEBUG=1`
enables extra diagnostics; `rc status` shows daemon/shared/devices; `rc
devices` / `rc revoke` manage devices. `rc install` is idempotent: it copies the binary to
`~/.local/bin/rc`, writes `~/Library/LaunchAgents/dev.rc.daemon.plist`
(`RunAtLoad`, `KeepAlive`, `Umask 077`, fixed system PATH), and bootstraps
the agent. It does not use sudo or modify system-wide files.

## Upgrading from earlier rc versions

Upgrading is automatic and transactional; no manual JSON editing is
required. On first load (including during `make install`) rc migrates a
legacy config in place: the original bytes are preserved as
`~/.rc/.rc-config-backup-<timestamp>`, the removed `reverse_proxy` key is
dropped (its insecure behaviour is never reactivated), remote-listener
invariants are repaired (`require_pop`, `max_devices: 1`,
`device_ttl_days` ≤ 30), and a write failure rolls back to the original
bytes. Unknown fields other than known legacy keys still fail closed
untouched; `rc doctor` shows the result. Then prepare the secure
LAN-first deployment:

```sh
rc setup   # LAN-first: direct TLS listener + rc CA certificate for your
           # public hostname (recovered from the migration backup);
           # exposure stays OFF until you enable it
rc expose on --ttl 8h
rc pair --qr --replace   # scan with the iPhone (install the printed CA
                         # profile on the iPhone once, first)
```

- **LAN-only acceptance (`rc setup lan`)** needs no DNS or router changes:
  the Mac's Bonjour `.local` name resolves on the home Wi-Fi, the listener
  binds only the Mac's private LAN address (never a routable one, so an
  exposed window cannot be reached from the Internet), and the rc CA
  (reissued under the same key to also permit the `.local` name) signs the
  certificate — reinstall its profile on the iPhone if setup says it
  changed. For final Internet use prefer a publicly trusted certificate
  (e.g. ACME DNS-01 with a zone-scoped token) and skip the private CA
  profile; the rc CA also works if its profile is installed.
- **Direct IPv6 Internet deployment** (owner-operated DNS/router steps, rc
  changes none of them): publish a DNS-only AAAA record for your hostname
  with the Mac's stable IPv6 (`rc net` prints it; Iliad Fibra is
  IPv6-native with MAP-E shared IPv4, and the iliadbox does not answer
  PCP), allow inbound TCP 8788 to the Mac in the iliadbox IPv6 firewall
  («Gestione delle porte» / «Configurazione IPv6»), run `rc setup`, then
  `rc expose on`. TLS terminates on the Mac; no relay sees plaintext.
- **There is no reverse-proxy mode any more.** Same-machine tunnels must
  target the verified HTTPS loopback origin (`https://127.0.0.1:8788`)
  with a real certificate; the plain `http://127.0.0.1:8787` web UI is not
  bound while a remote TLS listener is configured. A terminating edge
  still sees plaintext — for confidential sessions use the opaque
  transports (direct, `ssh -R`, or `rc relay`).
- **CLI/daemon version mismatch** (including a pre-consolidation daemon)
  fails with a clear `rc restart` instruction instead of opaque errors.
- **Devices:** at startup with a remote listener, rc reconciles legacy
  state once: expiries are clamped to 30 days and, if more than one device
  is active, all but the newest are revoked (the daemon log says so).
  Keyless (cookie-only) devices cannot use remote listeners — re-pair from
  the Mac: `rc pair --qr --replace`, then scan again. Verify with
  `rc devices`.
- **Relay tokens** must carry 32 bytes of material (`openssl rand -base64 32`
  or hex); weak tokens are refused at startup. Control-port auth failures
  are rate-limited per source IP, and the connector target is loopback-only
  (the removed `--allow-nonloopback-target` flag is now a usage error).
- **`rc expose on` is always finite** (default 4h, max 24h; `--read-only`
  for monitoring-only windows). Windows never survive a daemon restart.
- **`rc ca init --unconstrained` was removed**; init always requires a
  hostname. Existing CA files are untouched.

## Troubleshooting

Run `rc doctor` first; it prints `OK` / `WARN` / `FAIL` with explicit fixes.

- **Keeper socket path too long** — `rc run` fails closed when `RC_HOME` is so
  deep that the session socket path exceeds the OS limit (~104 bytes). Use a
  shorter `RC_HOME`; the default `~/.rc` always fits. Daemon logs are in
  `~/.rc/daemon.log`.
- **`rc run` cannot find a command** — `rc run` resolves an executable using your
  current `PATH`; shell builtins/aliases are not executables. Use the actual
  command name or wrap it in a script.
- **Session exists and is not managed by rc** — choose `--name other` or use
  `rc attach <session>`; rc never takes over unmanaged sessions.
- **No shared sessions on phone** — use `rc list`; run `rc attach <session>` or
  `rc run <agent>`; `rc off` clears shares by design.
- **Browser says the device key is missing / requests fail after clearing
  browser data** — the paired device key lives in the browser's IndexedDB;
  if it was cleared there is intentionally no recovery: run `rc devices`,
  `rc revoke <device>` on the Mac, then `rc pair --qr` and enroll again.
- **Direct URL unreachable from outside but works on LAN** — check `rc doctor`
  (direct exposure state and TLS coverage), `rc status` (`exposed=true`?),
  `rc net` (stable IPv6 present?), then the router side: IPv6 firewall/
  pinhole for IPv6-direct, or the manual WAN→LAN forward inside your
  assigned port block for forwarded IPv4. `rc expose off` refuses new
  connections immediately by design.
- **DDNS name stale after a network change** — `rc ddns` updates only while
  it runs in the foreground and only when the stable address changes; check
  its output and the token scope (Cloudflare needs Zone:DNS:Edit on the
  zone). Temporary (privacy) IPv6 addresses are never published.
- **Relay connect authentication rejected** — token mismatch between the
  two sides' environments, or fingerprint mismatch (`openssl x509 ...
  | shasum -a 256` on the relay host vs `--fingerprint` on the Mac).
  The Mac connector logs only the outcome, never the token.
- **Phone cannot connect remotely** — verify `rc doctor` passes TLS checks,
  your external tunnel (`cloudflared` or `ssh`) is running, the relay firewall
  exposes only the chosen port, `cloudflared` targets `https://127.0.0.1:8788`
  with a certificate covering `public_url` (or your SSH `-R` target does), and
  the certificate is trusted by the iPhone. Check your tunnel service logs; `rc`
  does not supervise external tunnels. Never disable certificate or host-key
  verification.
- **Locked out / lost devices** — `rc off` revokes all devices and clears shares
  (managed sessions remain); pair again with `rc pair`.
- **External tunnel keeps reconnecting** — for Cloudflare inspect your
  foreground `cloudflared tunnel run` output (or its LaunchAgent/service logs
  if you installed the optional step 9 service), credentials-file path, ingress
  validation and `cloudflared tunnel info`; for SSH inspect your own `ssh`
  process/service, key permissions (`0600`), `known_hosts` and remote port bind
  permissions (`GatewayPorts`). `rc` does not manage these processes.
- **`daemon already running`** — another daemon owns the socket/flock; use `rc
  status`, `rc restart`/`rc stop`, or check for a stray foreground `rc daemon`.
- **Stale socket after a killed daemon** — `rc doctor` reports an unreachable
  socket; `rc stop`/`uninstall` treat a stale socket as gone when no daemon flock
  is held, but you can recover manually with `rm ~/.rc/rc.sock` if needed. Never
  delete a socket while a daemon is running.
- **Permissions error** — `~/.rc` must be `0700`, config/state/socket `0600`;
  doctor prints the exact `chmod` command. Fix rather than loosening. TLS private
  keys must be regular files owned by you with no group/world bits.
- **After Mac reboot** — running sessions do not survive a reboot; launchd
  restarts the daemon, devices/config/shares remain, inactive shares are shown
  as `inactive` by `rc list`; start sessions again with `rc run` as needed.

## Uninstall

Plain `rc uninstall` stops/removes the LaunchAgent and `~/.local/bin/rc` and
keeps `~/.rc`; `--purge` also removes `~/.rc` (devices, config, state, log):

```sh
rc uninstall
rc uninstall --purge
```

`--purge` validates the data directory before touching the LaunchAgent/binary and
only removes the default `~/.rc`, a direct `rc-*` child of home, or a dedicated
`rc-*` leaf under a temporary root; custom `RC_HOME` locations elsewhere are
refused safely (remove them manually if intended).

Uninstall never terminates keeper sessions; `--purge` refuses outright while
verified keeper sessions exist (stop them first with `rc stop <name>`). Remove
the relay config/certificate and DNS/firewall entries separately on the relay host.

## Development

```sh
make help
make build
make check
make test
make race
make coverage
make fuzz
make browser-test
make run CMD="opencode"
```

`make check` runs the gofmt check, `go vet`, the test suite and the race
detector. `make browser-test` is an optional, dev-only Chrome/CDP regression
test for the terminal ANSI renderer (python3 stdlib plus a local
Chrome/Chromium; isolated daemon and keepers, never your live sessions) and is
deliberately not part of `make check`.

Tests use isolated disposable `RC_HOME` directories under short `/tmp` prefixes
and never touch existing user sessions. Automated Go tests cover the
application, TLS origin, auth, stores, lifecycle, keeper/PTY/IPC and CLI
helpers; there is **no
automated test for external `cloudflared` or `sshd`** because those services are
external and not supervised by rc. Validate them manually: run your tunnel,
confirm `https://rc.example.com/` answers over valid TLS with no warnings
(a generic `404 Not Found` before pairing is expected),
confirm the origin sees the expected `Host`/`Origin` (pinning `httpHostHeader`
for Cloudflare), then complete `rc pair` and a Paste/Enter smoke test from the
iPhone. `govulncheck` is not installed by this repository; if you have it, run
`govulncheck ./...` as an extra check.

**Known limitations** (details in `STATE.md` / `SECURITY.md`): no WebAuthn/passkey
initial implementation; remote requires your own external tunnel (Cloudflare
Tunnel or external OpenSSH) plus DNS and a trusted TLS certificate, with no
built-in tunnel supervisor; launchd install is macOS-only (Linux daemon/CLI works
with manual running, systemd helper planned); remote snapshot rendering is a
documented VT subset (no rewrap on resize, no graphics); local HTTP
loopback cookie is not `Secure` (loopback only; remote uses HTTPS); global rate
limits can temporarily throttle legitimate users during abuse; same-user local
processes are trusted (keeper IPC roles are self-asserted within the same-user
boundary); if a keeper is killed, its child does not survive.
