# rc — Plan and Architecture (Release Candidate)

`rc` is a minimal, self-hosted, harness-agnostic remote control utility for
terminal applications (especially AI coding agents), using a native per-session
keeper/PTY runtime as the terminal backend (tmux was removed; see NATIVE.md).
The release candidate keeps the implementation small, auditable
and standard-library-only, with an iPhone-friendly embedded PWA.

> **Addendum (legacy transport removal):** references below to the direct
> IPv6/IPv4 + TLS listeners, `rc relay`, `rc ddns`, the PCP client, `rc ca`
> and `rc net` describe removed experiments, kept as design history. The
> only remote transport in the current implementation is a Cloudflare
> Tunnel (rc-managed or owner-run) carrying E2EE ciphertext to the
> loopback `e2ee_listen` listener; see SECURITY.md for the current model.

## Constraints (all phases)

- Go standard library only; no npm, Node.js, frontend frameworks, CDN, database,
  Docker, telemetry, analytics, external assets or automatic remote updates.
- Vanilla HTML5/CSS/JS embedded into one executable (`//go:embed`).
- macOS ARM64 first; Linux ARM64/AMD64 best-effort for daemon/CLI; launchd
  installation is macOS-only.
- The native keeper runtime is the terminal backend; rc owns only sessions it
  launched via `rc run` and never attaches to, resizes, renames or terminates
  foreign processes. Session allowlisting is not an OS sandbox.
- Prefer mature system tools and protocols over custom implementations; no custom
  cryptography or improvised authentication protocols.
- Never interpolate untrusted input into shell commands; use argv subprocesses.
- Keep PLAN.md, SECURITY.md, STATE.md, README.md current; local commits only, no
  push/public deployment without explicit approval.

## Environment tested

- Go 1.27.5 darwin/arm64 (historical tmux 3.8a noted for the pre-native era).
- macOS 26.5.2, 8 CPUs, 16 GiB RAM. Tests use disposable isolated `RC_HOME`
  directories under short `/tmp` prefixes; live sessions are never touched.
- Cloudflare Tunnel runs either rc-managed (integrated lifecycle,
  fake-executable tests) or owner-managed (external mode); OpenSSH
  remains owner-managed with no loopback sshd test.

## Backend decision (P0, superseded by NATIVE.md)

> Historical: the capture-pane/tmux decision below was superseded by
> the native keeper runtime (NATIVE.md, Phase 5 complete). Kept as the
> record of the original backend rationale.

## Backend decision (P0, retained)

### Snapshot polling via `capture-pane` (chosen)

- `tmux capture-pane -p -e -t <pane> -S -<maxLines>` returns styled text (ANSI
  SGR preserved); results are trimmed to the last `max_lines` rows and a
  bounded tail byte buffer. The browser renders SGR styles safely (text nodes
  and validated styles only); there is still no terminal emulator.
- Spawns short-lived tmux clients; daemon never attaches a tmux client, never
  changes dimensions and owns no tmux session resources.
- In-process hub polls only while at least one authenticated SSE subscriber exists;
  per-session dedupe and size-1 latest-wins channels; idle means zero tmux work.

### tmux control mode / hybrid (rejected for now)

- Requires an attached tmux client (`tmux -C attach`): affects client counts/status,
  can interact with `destroy-unattached`, and `refresh-client -C` resized test
  panes (100x30 -> 60x15). Emits raw ANSI requiring emulation/reconciliation.
- Hybrid notification-triggered snapshots keep the persistent-client drawbacks and
  add protocol parsing. Revisit only if measurements show polling is insufficient.

### tmux command surface

- Daemon uses only `list-sessions`, `list-panes`, `display-message`, `capture-pane`,
  `load-buffer`, `paste-buffer`, `delete-buffer`, `send-keys`.
- CLI `rc run` additionally uses `new-session`, `set-option` (managed marker on
  the session it just created), `display-message`, `attach-session`; `rc attach
  --pid` uses `ps` for ancestry; `rc attach` only resolves via `list-sessions` /
  `display-message`. No `run-shell`, `source-file`, `if-shell`, arbitrary tmux
  commands or generic shell API exist.
- Targets are validated tmux IDs (`$N`, `%N`); session names/request input never
  become tmux targets. `load-buffer` reads stdin with daemon-generated buffer names;
  `paste-buffer -p -r -d` keeps default tmux vis sanitization (no `-S`), preserves
  LF, inserts bracketed markers when supported and never appends Enter. CR/NUL are
  rejected; multiline paste requires `#{bracket_paste_flag}` = 1.

## Implemented architecture (RC)

### Authentication and devices (P1)

- `rc pair` (only via 0600 Unix admin socket) creates an in-memory enrollment
  with 5-minute TTL (max 8 pending): a 256-bit path capability gating the
  enrollment page (`/pair/<capability>`, GET/HEAD never consume) plus a
  256-bit fragment secret (`#<secret>.<macPub>` on the relay-confidentiality
  branch, never in a URL/query or rc logs; sent once in the enrollment POST
  body over the configured TLS transport);
  pair page scrubs both from history. Unauthenticated UI/assets return an
  identical generic 404; the app is served only to authenticated devices.
- Device enrollment creates an independent `dev-*` identity and 256-bit opaque
  session token; only SHA-256(token) is stored in `state.json` (0600, dir 0700).
  Cookie: `HttpOnly`, `SameSite=Strict`, `Secure` over TLS, Max-Age to expiry;
  default device TTL 10 days. No localStorage/sessionStorage/service worker.
- Every API route except the capability-gated enrollment surface
  (`/pair/<capability>` page/assets, `POST /enroll/<capability>`) requires a
  valid non-expired device cookie; the app shell and all other assets are
  served only to authenticated devices (everything else is a generic 404).
  Failed auth and enrollment are rate-limited; API
  requests have a bounded global rate and connection cap. Valid auth bypasses the
  failure limiter so broken clients cannot lock out paired devices.
- `rc devices`, `rc revoke ID`, `rc off`; revocation/expiry immediately closes
  active SSE streams (per-stream revocation channel + expiry timer) and prevents
  further input (`authGate` write lock waits for in-flight mutations to finish,
  then removes the device before returning).
- WebAuthn/passkeys evaluated and deferred: correct implementation requires
  disproportionate protocol/compliance surface without a dependency; no partial
  or custom biometric stack. Face ID/Touch ID protects the browser/phone holding
  the persistent cookie; passkeys are a future enhancement. mTLS evaluated and
  rejected for iPhone Safari UX/cert distribution complexity.
- Strict `Host` allowlist (loopback + configured public hosts), `Origin` required
  and exact on mutations, `X-RC-CSRF: 1`, JSON Content-Type, no CORS headers;
  `/admin/*` exists only on the Unix socket (0600, owner-checked by CLI).

### Remote transport (P2)

- **Cloudflare Tunnel Free (recommended, optional, external):** documented in
  README as the simplest deployment path. It is entirely external to `rc`: each
  user configures their own Cloudflare account, domain, tunnel UUID, credentials,
  DNS and ingress; the recommended lifecycle is a foreground
  `cloudflared tunnel run` (Ctrl+C stops it), with a persistent service only as
  an optional advanced alternative. In managed mode (`tunnel_mode=managed`)
  rc orchestrates those same official steps (`--create-tunnel`) and owns the
  resulting cloudflared process; rc never exposes itself without an explicit
  `rc on`, and remains fully functional without Cloudflare.
  Ingress points `https://rc.example.com` at the Mac's loopback HTTPS listener
  (`https://127.0.0.1:8788`, certificate covered/validated; `caPool` for Origin CA,
  never `noTLSVerify`). Cloudflare terminates browser TLS at the edge and is
  trusted for the edge in this mode (can observe HTTP/metadata); the
  `cloudflared`↔Mac origin is TLS-verified. Cloudflare Access is documented as an
  optional additional edge gate; rc device auth remains required. All
  machine-specific Cloudflare/domain/credential config stays outside the repo.
- **External OpenSSH reverse forwarding with end-to-end TLS terminating on the
  Mac (documented, no built-in supervisor):** for users who do not want
  Cloudflare edge visibility, README shows a generic external `ssh -N -T ... -R
  0.0.0.0:8443:127.0.0.1:8788 ...` command (or user-owned LaunchAgent). The
  daemon only serves loopback HTTP (loopback Host only) and loopback HTTPS/TLS
  1.3 (`crypto/tls`, validated certificate/key/host coverage, no
  `InsecureSkipVerify`; private key must be a regular file owned by the current
  user with no group/world access). Relay forwards opaque TLS bytes and cannot
  read/replace HTML/JS/API/prompts. **Architectural decision after external
  review:** the previously integrated SSH tunnel supervisor/config/status/doctor
  code was removed. OpenSSH already owns host-key verification, identity
  selection, keepalives and forwarding; externalizing it deletes lifecycle,
  process-supervision, shutdown and argument-validation surface from rc and keeps
  installation simple. Users monitor their own tunnel service; `rc doctor`
  validates only rc's daemon/TLS/config/launchd/state. Strict host checking and
  verified host keys remain documented requirements.
- Rejected/alternatives: custom transparent TLS relay (more code/relay trust and
  TLS-termination risk), WireGuard (mature but requires system app/endpoint and a
  reachable relay/NAT solution; optional deployment, not built in), Web Crypto
  application-layer encryption on top of TLS (redundant custom crypto risk).
- Production relay/DNS/certificate provisioning is explicit external
  infrastructure. Go tests cover the TLS listener/certificate validation and
  loopback auth/security paths only; Cloudflare Tunnel and external OpenSSH are
  validated manually per the README checklist. The managed
  cloudflared lifecycle (tunnel_mode=managed) is integrated and
  tested against a fake executable; the real service is manual.

### CLI, installation, lifecycle

- `rc install`: no sudo; copies executable atomically to `~/.local/bin/rc`
  (0755), creates `~/.rc` (0700) and default `config.json` (0600), renders/writes
  `~/Library/LaunchAgents/dev.rc.daemon.plist` (RunAtLoad, KeepAlive, Umask 077,
  PATH with discovered tmux directory, log `~/.rc/daemon.log`), bootout+bootstrap
  for safe upgrades. Refuses if tmux missing with remediation. Preserves tmux.
- `rc uninstall [--purge]`, `start`, `stop`, `restart`, `status`, `doctor`,
  `daemon`: launchctl wrappers with clear errors; default uninstall preserves
  state, `--purge` removes `~/.rc` (refuses unsafe paths). Linux daemon works;
  systemd helper deferred/documented.
- `rc run [--name NAME] [--detach] -- cmd args...`: checks daemon, resolves
  executable/cwd, creates managed tmux session (`rc-<basename>` or `--name`) with
  `new-session -d -c cwd -P -F '#{session_id}' <rc-bin> __exec <env-file> <cmd> args`,
  marks session `@rc_managed 1`, shares via admin socket, attaches local tmux
  client unless `--detach`. Environment is passed via a private 0600 snapshot in
  `~/.rc/run/`; hidden `__exec` validates owner/mode/name, removes the file, merges
  pane-essential `TERM/TMUX/TMUX_PANE/TMUX_TMPDIR`, and `exec`s the command; cwd
  and exact args are preserved. Reuses only rc-managed sessions; conflicts error.
  Stale env files older than 1h are removed opportunistically.
- `rc attach SESSION`: resolves exact session via tmux list metadata and stores a
  pinned share (tmux server PID + session ID + creation time + name); no attach or
  resize. `rc attach --pid PID`: ancestor walk via `ps` against pane PIDs; no
  injection/PTY hijack.
- `rc off`: revoke all devices, clear shares/pending enrollments/streams; tmux
  untouched. Daemon restart persists devices/shares and preserves sessions; Mac
  reboot kills tmux sessions (not claimed to survive) but launchd restarts daemon.

### Terminal correctness, reliability, PWA

- Session identity pinned; authorization re-checked from live tmux metadata on
  every request/poll and immediately before input under per-session input mutex
  and auth read gate. Input idempotency via optional `X-RC-Request-Id`
  (`[A-Za-z0-9_-]{8,128}`) with bounded in-memory TTL cache that waits on
  in-flight duplicates; failed requests do not record success. No replay/queues.
- Hub stops all polling on last unsubscribe; bounded SSE channels, max clients,
  connection cap per shared TCP listener semaphore, body/capture limits, tmux
  command timeouts, SSE write deadlines, graceful HTTP shutdown.
- Logs contain startup/lifecycle/session-share/device-ID/revoke/error events only;
  never tokens, enrollment codes, prompts, terminal contents or URLs. `RC_DEBUG=1`
  logs redacted tmux argv (env values/user args redacted).
- UI: mobile-first responsive portrait/landscape; native dark/light CSS; manifest +
  icons + Home Screen meta; session selector; selectable `<pre>` terminal; copy
  snapshot; follow toggle; hold updates during text selection; stale badge/opacity;
  composer preserved on reconnect; separate Paste/Enter/Esc/Ctrl+C/Tab/arrows;
  accepted/rejected/uncertain feedback; no auto-retry; no service worker; strict
  CSP, `textContent` only, no inline script/style/CDN.

## Testing strategy

- Isolated tmux servers under `/tmp` (0700) with `TMUX`/`TMUX_PANE` removed from
  child env; cleanup kills only test servers/dirs. TestMain intercepts `__exec` so
  tests exercise the real pane helper without building a second binary.
- Unit/integration tests cover auth, enrollment, revocation, expiry, CSRF/Origin/
  Host, isolation/reuse, injection, XSS, paste controls, concurrency/dedupe,
  limits, HTTPS/TLS verification, launchd install/uninstall via fake launchctl,
  doctor, CLI helpers, stores/perms, transactional persistence-failure
  rollbacks, bounded shutdown with stalled polling, exact session-identity
  sharing, nested tmux attach args, and fuzz targets (paste validator, session
  IDs, keys, URL, env).
- `go test ./...`, `go test -race ./...`, `go vet ./...`, `gofmt`, bounded fuzz,
  coverage, build. `govulncheck` unavailable/not installed (do not install without
  approval); document if run separately.

## Review remediation decisions (first external review cycle)

- Kept mandatory loopback HTTPS origin (TLS 1.3, validated certificate/key/hosts)
  for Cloudflare Tunnel and external relays; did **not** add generic
  `X-Forwarded-*`/Cloudflare Access header trust. Plain HTTP listener accepts
  loopback Host names only; non-loopback `public_hosts` require HTTPS+TLS. This
  preserves `Secure` cookies/HSTS/https Origin validation fail-closed; verified
  HTTPS on loopback is preferred over a proxy-header mode for this RC (Cloudflare
  edge trust is documented; users needing relay-safe plaintext use external
  OpenSSH + TLS on Mac). A later opt-in `reverse_proxy` mode covers the
  narrower same-machine case: loopback-only plain HTTP behind a local
  tunnel/proxy daemon with an `https` public_url, scheme/`Secure` derived from
  configuration plus the exact Host allowlist, and no forwarded-header trust.
- Removed the integrated SSH tunnel supervisor (code/tests/config/doctor/status)
  in favor of external OpenSSH tooling, reducing lifecycle/attack surface.
- Fixed transactional persistence/rollback for device/share/off mutations;
  launchd bootout/uninstall fail-closed verification; ordered SSE
  revocation/expiry checks; bounded daemon shutdown; exact session identity for
  `rc run` sharing; request-id fingerprinting/conflict handling; strict trailing
  JSON rejection; TLS private-key permission/ownership checks; loopback-only HTTP
  Host policy; nested-tmux `switch-client`; private-directory pinning for
  `__exec`; daemon flock; minimal launchd daemon PATH; history sanitation rewrite.
  Regression tests were added for each confirmed defect.

## Future / out of scope for this candidate

- WebAuthn/passkey enrollment (only if a correct, auditable implementation is
  justified); QR pairing via the optional external `qrencode` tool only
  (`rc pair --qr`), with no bundled/custom QR encoder. Device-bound WebCrypto
  proof of possession assessed and deferred (see SECURITY.md).
- Linux systemd user unit helper; launchd-only now.
- Optional WireGuard deployment guidance/tooling; production relay automation.
- Full terminal emulation / alternate-screen scrollback reconstruction.
- P3 further polish (audit logs, rotation, multi-tenant isolation).
- Independent review findings through the final delta cycle were triaged and
  fixed in this candidate; manual Mac + Cloudflare Tunnel + iPhone deployment
  acceptance was completed successfully by the maintainer (see STATE.md).

### Post-V1 hardening and comfort ideas (maintainer TODO, not implemented)

Evaluated for a future release only; none of this is in V1, and each item
must keep the stdlib-only / vanilla-JS / no-mandatory-dependency constraints
and must not weaken the current invariants (no IP-bound auth, no silent
forwarded-header trust, explicit local sharing only).

- **Biometric app lock (Face ID / fingerprint on reopen):** desired UX is a
  lock screen whenever the phone app returns to foreground (like native
  mobile agent apps). Two very different strengths must not be confused:
  (a) a client-side overlay lock with no server verification is only
  friction against a casually unlocked phone — vanilla JS can do it
  (lock on `visibilitychange` after an idle timeout), but it must be
  labeled honestly as convenience, not authentication; (b) real proof
  requires WebAuthn/passkeys: enroll a platform credential at pair time,
  server-issued challenge on unlock, Go-stdlib verification of the
  assertion (no new dependencies needed for the crypto, but real protocol
  work: credential storage, counters, migration, recovery). iOS standalone
  PWA WebAuthn behavior must be validated on a real device first (historical
  platform-authenticator quirks in installed web apps). Suggested first
  step: spike (b) on a branch with a real iPhone, including the
  no-biometric fallback path; only ship if it is auditable end to end.
- **Password-style login ("like webmail"):** evaluated and currently
  rejected in favor of the pair-cookie model. A password verifier adds
  reset, lockout, reuse and phishing surface that a single-operator device
  tool does not need; the modern form of this idea is passkeys (above),
  which are passwordless and phishing-resistant. If login UX is revisited,
  prefer passkey-as-second-factor alongside (not instead of, initially)
  the existing paired-device cookie, with instant revocation retained.
- **Geo/IP restriction (operator stays in one home country on LAN/cellular):**
  preferred placement is the Cloudflare edge (Access geo/country rules),
  not rc: rc sits behind the tunnel and deliberately never reads client IPs
  or forwarded headers, and cellular egress is dynamic/CGNAT (IP allowlists
  are unusable; country-level is the practical ceiling, and carriers can
  occasionally egress via a neighboring country). An rc-side opt-in based
  on the edge-supplied country header would be a deliberate, documented
  trust change (spoofable on the plaintext loopback hop in `reverse_proxy`
  mode) and should only be considered if edge rules prove insufficient.
  Authentication itself must stay IP-independent.
- **Small PWA comfort/safety wins to evaluate:** Wake Lock while viewing a
  session (`navigator.wakeLock`, vanilla, no deps); idle auto-lock overlay
  (see biometric note (a) for honesty limits); clearer expired/revoked
  recovery already lands on guidance text. Web Push completion
  notifications, install prompts and icon badging were considered and are
  out of scope unless a future release explicitly budgets the server-side
  machinery (VAPID/subscription storage) and iOS PWA limitations.
- **Operational hygiene reminders (docs-only, no code):** periodic
  `rc devices` review and prompt revocation of stale devices; keep the
  tunnel foreground-first (`cloudflared tunnel run`, Ctrl+C stops it);
  enrollment links are never bookmarkable — only the permanent address
  landed on after pairing is (see README pairing notes).

## P0 — Relay confidentiality (implemented on branch `impl/relay-confidentiality`; V1 baseline preserved)

Status: **blocking requirement for confidential remote use.** The live
Cloudflare Tunnel was shut down by the maintainer until this has a
satisfactory architecture. Two independent read-only research reviews
(fresh reviewers, no shared conclusions, primary sources fetched
independently) agreed on the decisive point; this section records the
reconciled outcome.

**Implementation status (local branch, not merged to `main`, not
published):** Phase 2 is implemented — Mac Ed25519 identity with
pair-time fingerprint pinning, device P-256 WebCrypto proof of possession
with server-issued single-use challenges, `require_pop` fail-closed
config, PoP on **reads as well as writes** (the snapshot stream moved from
`EventSource` to authenticated `fetch` streaming; no cookie-only read
path), and `rc doctor` warnings for the non-confidential topologies
(`reverse_proxy` + `require_pop`, legacy cookie-only devices). Phase 1
(opaque TLS to the Mac listener via user-managed `ssh -R`/TCP relay or
WireGuard) already existed in V1 and is now the documented confidential
deployment; TLS-terminating modes remain explicitly not approved for
confidential sessions. **Phase 0 remains genuinely pending:** iOS
WebCrypto/IndexedDB persistence across Safari tab / Home Screen PWA /
Brave, WebKit storage eviction, enlarged-QR scan reliability and
long-lived fetch streaming on the physical phone have **not** been
validated and must not be claimed until the maintainer's real-device
acceptance. The research record below is retained unchanged.

**Decisive finding:** if the relay terminates browser TLS *and* delivers
the HTML/JS, an actively malicious or compromised relay owns the endpoint
that is supposed to do the encrypting. Application-layer encryption built
inside relay-delivered JS therefore cannot resist an active relay
(trojanized `pair.js`/`app.js` can capture the fragment secret, use
non-extractable keys as signing/decryption oracles, and inject terminal
input), and must never be marketed as end-to-end encryption against one.
It remains useful only against a passive/honest-but-curious relay
(edge logs, passive recording, read-only tunnel-credential compromise).
Cloudflare Tunnel (free HTTP/HTTPS ingress) cannot do opaque TLS
passthrough for a vanilla browser client (TCP routes require a
`cloudflared`/WARP client on the phone; Spectrum raw-TCP passthrough is
Enterprise+paid-add-on — vendor docs verified during research).

**Options compared** (relay compromise = worst case in that column):

| Option | Passive relay | Active relay / JS tamper | Stolen cookie alone | New rc code |
|---|---|---|---|---|
| A. App-layer (HPKE/Noise) over existing Tunnel | Protected | **Fails** (relay serves the JS) | Fails without PoP | High (~2k LOC incl. JS crypto + SSE rewrite) |
| B. Opaque TLS via `ssh -R`/TCP relay to Mac TLS 1.3 listener | Protected | Protected (up to WebPKI trust) | Fails in Phase 1 | ~0 LOC (already implemented) |
| C. Signed native iOS client + app-layer crypto | Protected | Protected (signed client) | Fixed by device keys | Very high (native app + signing ops) |
| D. WireGuard phone↔Mac (+ Mac TLS for Secure Context) | Protected | Protected | Fails without PoP | ~0–50 LOC (bind/forwarder question) |
| E. B (or WG hub) + QR-pinned Mac identity + device PoP | Protected | Protected | **Protected** | Moderate (~800–1,500 LOC incl. tests) |

All options leave relay-visible metadata (timing, volumes, host/IP) and
relay-controlled availability unchanged; traffic-analysis resistance is
explicitly out of scope.

**Recommended phased architecture (reconciled):**

- **Phase 0 — empirical spikes on the real iPhone (gate for everything):**
  WebCrypto non-extractable `CryptoKey` generation/persistence in
  IndexedDB (ECDSA P-256 primary candidate; Ed25519 alternative) across
  Safari tab / Home Screen PWA / Brave iOS / Lockdown Mode, including
  WebKit's 7-day script-writable-storage eviction in tabs vs the Home
  Screen Web App exemption; QR scan reliability with an enlarged pairing
  URL; `fetch()`-streaming SSE behavior if PoP-on-reads is ever required
  (`EventSource` cannot send proof headers).
- **Phase 1 — move TLS termination back to the Mac (unblocks confidential
  use):** opaque relay (documented `ssh -R` to `127.0.0.1:8788`, relay
  hostname cert via ACME DNS-01 with CAA `accounturi`, or a private CA
  installed on the phone; private key only on the Mac). A WireGuard hub
  variant (no public HTTPS port, cleaner Wi-Fi↔cellular roaming, iOS WG
  app required) is the evaluated alternative if the operator prefers no
  public TLS listener; direct WireGuard needs a public endpoint and
  still needs Mac TLS 1.3 for Safari Secure Context. `reverse_proxy`
  mode is prohibited for confidential sessions.
- **Phase 2 — identity pinning + device proof-of-possession:** Mac
  Ed25519 identity key generated once (0600 in the data dir); QR fragment
  additionally carries the Mac public key (short fingerprint printed by
  `rc pair` for eyeball comparison); device signing keypair (WebCrypto,
  `extractable: false`, IndexedDB) registered at enrollment inside the
  E2E TLS channel; per-request DPoP-style proofs (RFC 9449 pattern /
  RFC 9421 signatures) over method/path/body-digest with server-issued
  single-use nonces (or a per-boot nonce), fail-closed with no
  cookie-only fallback for PoP-enrolled devices, key eviction ⇒ guided
  re-pair. Server-side enforcement is a config lock, never client
  negotiation (no downgrade path). PoP-on-writes vs PoP-on-reads (SSE)
  is an explicit decision point: reads via `EventSource`+cookie leave
  terminal output readable with a stolen cookie even when writes are
  bound; binding reads forces the `fetch()`-streaming rewrite.
- **Phase 3 — hardening (optional):** TLS certificate hot-reload so
  renewal never interrupts streams, `rc doctor` checks for the
  confidential topology, periodic cert-expiry warnings.

**Explicit non-claims until implemented and validated:** Option A over a
TLS-terminating relay is passive-confidentiality only, not E2EE; no
option protects against a compromised Mac, phone, browser, CA/DNS
system (public-CA path), or relay availability/metadata abuse; HPKE
(Go stdlib `crypto/hpke`, Go ≥1.26, base mode) is a candidate primitive
for defense-in-depth inside E, not a standalone fix, because browsers
have no native HPKE and hand-written JS HPKE would be new unaudited
crypto in the worst spot. Signal-style ratchets and `age` were
evaluated and rejected for this traffic shape (async/file models).

**Key references:** RFC 8446 (TLS 1.3), RFC 9180 (HPKE), RFC 9421/RFC 9449
(HTTP message signatures / DPoP), RFC 9266 (channel bindings — not exposed
to browser JS), Noise Protocol Framework rev. 34, WireGuard whitepaper
(NDSS 2017), WebKit Tracking Prevention + storage-policy posts (7-day
script-writable eviction; Home Screen Web App exemption), MDN Web Crypto
compatibility (Safari 17+ X25519/Ed25519), Cloudflare Spectrum/Tunnel
protocol docs (passthrough limits and plan gating), Go `crypto/hpke` and
`crypto/tls` package docs.

## Zero-cost networking (branch `feat/direct-ipv6-relay`)

Implemented: gated `direct_listen` (IPv6-direct or LAN-IPv4 behind a manual
router forward such as MAP-E inbound; starts disabled, `rc expose on|off`),
foreground `rc ddns` (Cloudflare/deSEC/DuckDNS/webhook, stable-address
selection via `rc net`), self-hosted opaque `rc relay` (signal-and-dial,
fingerprint-pinned control TLS + HMAC auth, token from environment), and
single-owner `max_devices` with Mac-only replacement (`rc pair --replace`).
Explicitly not built (both independent research reviews concurred): UPnP
auto-mapping (unauthenticated LAN trust, IPv4-only), WebRTC/ICE hole
punching for a browser client (needs a non-stdlib WebRTC stack +
signaling; no traversal guarantee), WireGuard as browser transport
(requires a VPN app on iOS). PCP was initially in this list; the follow-up
hardening milestone (`feat/auto-net-hardening`, stacked on this branch)
revisited it with fresh Ember + Neon research and built an opt-in,
gate-bound MAP-only client instead — see the hardening status below.
NAT-PMP remains deferred (probe evidence first via `rc net --pcp`). An IPv4-only client network
cannot reach an IPv6-only server without a relay/translator — documented
impossibility, not a roadmap item. Review status: independent Ember review
(CONDITIONAL PASS) and Neon review (BLOCKED) on the first implementation;
all confirmed findings reconciled with regression tests (bounded relay
lines and caps, DDNS token scrubbing and redirect refusal, IPv6-only bind,
splice half-close with shared-activity idle, real deSEC wire format with
explicit zone, tracked-connection termination on `rc expose off` including
the accept/register race, multi-device `--replace` revocation), followed by
delta closure reviews. Home-network acceptance (prefix
stability, CPE IPv6 firewall state, inbound reachability from cellular
and external Wi-Fi) is pending the maintainer's on-site tests; see STATE.md.

**Hardening milestone status (`feat/auto-net-hardening`, stacked):**
implemented with regression tests — `rc expose on --ttl DURATION`
(server-enforced expiry, monotonic timer + wall-clock accept backstop for
macOS sleep), dual-stack `direct_listen_v4` sharing one gate (same port,
separate public/loopback connection budgets), opt-in PCP MAP client bound
to the gate (`pcp_enabled`; <=30m lifetimes, persisted nonces, epoch
divergence recreation, sanity-checked replies, `rc net --pcp` read-only
probe), cert hot-reload for operator-run ACME (lego/certbot files picked
up at handshakes; corrupt replacement keeps previous, expired fails
closed), local private CA (`rc ca init <hostname>` required, or the
explicit `--unconstrained` opt-in; single-hostname name constraints),
`rc ca issue`, iOS profile), relay hardening
(loopback-only connector target unless `--allow-nonloopback-target`,
per-source-IP pending cap), non-SSE write deadlines, ctx-aware splice
cancellation, DNS evidence-class reporting in `rc net`/`rc doctor`, and
Go fuzz seeds for the relay-line and PCP parsers. Library evaluation
(measured dependency graphs/binary sizes, both reviewers concurred):
CertMagic deferred (~11 MB linked vs 2.3 MB hello-world, 31-module graph,
go>=1.26 requirement — revisit if external renewal proves painful);
`tailscale.com/portmapper` rejected (388-553 module graph, eventbus/
netmon lifecycle, UDP-only PCP); `go-i2p/go-nat-listener` rejected
(IPv4-only, no PCP); `vitalvas/nat-pmp` rejected (no LICENSE, internal/
packages, Linux-only); Caddy-as-gateway documented as viable-but-third
(access-log cookie/URI leakage trap, admin API must be disabled, custom
xcaddy build needed for DNS providers, exposure-off becomes a second
process to stop). NAT-PMP client deferred until `rc net --pcp` shows a
NAT-PMP-only gateway on the home router. Dual adversarial review
(Ember Max; Neon High via `agy` on an isolated copy) completed and
reconciled at `7c49b9a` — confirmed findings fixed with regression
tests (PCP wire encoding/nonce/lifecycle races, TTL enforcement,
CA constraints and key checks, cert-reload and relay hardening,
write deadlines); `make check` + `make browser-test` green.
Whole-system audit on `audit/whole-system` (dual independent research
Ember+Neon + dual adversarial review, reconciled): Let's Encrypt IP
certificates are GA (160h `shortlived`, HTTP-01/TLS-ALPN-01 only) but
rejected for dynamic IPv6 + sleeping Macs (~110 validations/yr, open
80/443, origin churn breaks stored credentials); CertMagic and Caddy
remain deferred (dependency/supervision surface buys nothing over
stdlib TLS + external lego for DDNS-hostname ACME); mTLS rejected
(Brave/iOS cannot reach profile identity keys); private CA stays, but
`rc ca init` now requires a hostname constraint by default and iOS
name-constraint enforcement for root-carried constraints remains
empirically unverified — the on-device negative test (out-of-scope
leaf must fail in Safari) is part of home acceptance. Confirmed
review defects (revocation/exposure/enrollment races, listener
budgets, relay pinning/caps, browser state clearing, PCP/DDNS/file
metadata) fixed with regression tests; footprint measured (binary
12.6 MB vs 12.0 MB V1, idle RSS ~15 MB both) with no new dependencies.
Feature freeze after this milestone until home-network + iPhone
acceptance.

## Phase C2 — WebAuthn unlock lock (designed, not implemented)

Goal: after pairing (PoP already proves the device key), require a
platform-authenticator user-verification (Face ID / Touch ID) ceremony to
unlock the UI on first load, on foreground return after inactivity, and
before paste/keys mutations when locked. Design sketch, deliberately a
separate reviewable change from networking:

- Distinction from PoP: proof of possession proves the *device key* is
  present (per-request, already enforced); WebAuthn user verification adds
  proof a *human* unlocked the device (Face ID/Touch ID) within a bounded
  server-side window. Neither substitutes for the other; WebAuthn here is
  an unlock gate only, never a second login or enrollment path, and it
  must fail closed on WebAuthn-enrolled devices (no silent PoP-only
  downgrade after a failed ceremony).

- Enrollment (Mac-authorized, with or without PoP key): pair page calls
  `navigator.credentials.create` with `userVerification: "required"`,
  `authenticatorSelection.userVerification` required, attestation
  `none`; server stores credential ID + COSE public key on the device.
- Unlock: server issues a single-use WebAuthn challenge bound to the
  device; client `navigator.credentials.get` (UV required, timeout 60s);
  server verifies authenticatorData (RP ID hash, UP/UV flags), parses the
  COSE key (minimal self-written CBOR subset for EC2/OKP — the riskiest
  new code, needs adversarial tests), checks signature counter
  monotonicity when present, and marks the device session unlocked for a
  bounded window (e.g. 10 minutes of inactivity, server-side clock).
- Locked state gates mutations (and optionally snapshot reads) server-side:
  PoP remains necessary but not sufficient while locked; there is no
  fallback path around a failed/absent authenticator on a WebAuthn-enrolled
  device. Devices that cannot do WebAuthn (probe via
  `PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()`)
  stay PoP-only and are labeled as such in `rc devices`.
- iOS caveats to validate on device first: Safari vs Home Screen Web App vs
  Brave (WebKit) platform-authenticator availability and RP-ID/origin
  requirements (secure context, exact host), passkey sync confusion across
  browsers, and behavior after storage eviction (new enrollment required).
- Estimated size: ~250 lines Go (challenge store reuse, COSE parsing,
  verification) + ~150 lines JS + tests. Do not implement until the iOS
  availability spike passes on the maintainer's phone.

## Security consolidation (branch `sec/consolidation`, from `audit/whole-system` @ 3597982)

Implemented and locally committed; no merge/push/tag/publication until
physical home-network + iPhone acceptance. The consolidation removes
weaker access paths instead of adding compensating mechanisms:

- **Legacy `reverse_proxy` mode removed.** TLS always terminates on the
  Mac; configs still carrying the key fail closed at load. The plain HTTP
  listener is bound only in local-only mode. TLS Host allowlists exclude
  loopback names; local administration stays on the Unix socket.
- **Single-owner remote invariants, enforced (`ValidateConfig`):** every
  remote listener (`tls_listen`, `direct_listen`, `direct_listen_v4`)
  requires `require_pop=true` and `max_devices=1`, an https non-loopback
  `public_url`, and `device_ttl_days` ≤ 30. Default `max_devices` is 1.
- **One exposure lifecycle.** A single gate governs direct IPv4/IPv6 and
  `tls_listen`; windows are finite by construction (default 4h, max 24h,
  no indefinite path); the underlying sockets close while off and rebind
  lazily on enable; PoP challenges are invalidated on disable; PCP
  mappings follow the gate. Independently launched helpers (`rc relay
  connect`, `rc ddns`, `ssh -R`, `cloudflared`) remain owner-managed and
  are not claimed to stop with `rc off` — with exposure off they reach a
  closed socket.
- **Read-only windows** (`rc expose on --read-only`): paste/keys refused
  server-side after re-authentication under the auth gate, including
  writes queued behind the per-session input lock.
- **Startup reconciliation** for upgraded installs: with a remote listener
  configured, legacy device expiries clamp to 30 days and all but the
  newest active device are revoked (transactional, logged).
- **Activity integrity:** `LastSeenAt` recorded only after successful PoP
  verification (keyless local devices: after full cookie auth on non-
  challenge API calls), never on cookie-only bootstrap paths.
- **Protocol versioning without knobs:** single compiled-in version
  (`rc-pop-v1`, relay `HELLO … v1` + `rc-relay-stream-v1`), persisted
  per-device `proto_version`/`key_alg` bound into the enrollment
  signature; mismatch fails closed and requires re-pairing. The browser
  Ed25519 "continue anyway" fallback is gone (pre-flight probe fails
  closed before any secret is sent).
- **Relay hardening:** tokens need 32 bytes of decoded key material
  (enforced in CLI and `run*` entry points; generation stays external:
  `openssl rand -base64 32`); control-port auth failures rate-limited
  per IP (5/min → 60s block, hard-capped table); target loopback-only
  with no override flag (preset addresses revalidated as loopback).
- **Reproducible zero-dependency build:** `CGO_ENABLED=0`, `-trimpath
  -buildvcs=false`, `make check` fails if `go list -m all` reports any
  external module; `make install` runs the same gate.
- Freezes retained: no WebRTC/ICE/TURN, no WebAuthn production code,
  no NAT-traversal additions, no PCP removal/MAP-E assumptions — all
  still gated on physical Iliad Fibra + iPhone measurements.

## UX consolidation (2026-12-23, branch feat/ux-consolidation)

Goal: users operate RC without remembering command order or
interpreting booleans. No architectural change: same keepers,
same E2EE, same tunnel ownership; complexity moves into the
implementation.

- **Shared status model** (`status.go`): one derivation from a
  live `/admin/status` snapshot, used by `rc status` and the
  dashboard. States are observed facts (tunnel process + local
  probe readiness, last authenticated E2EE handshake, connected
  clients, per-session local/remote attach), never configuration
  echoes. Wire additions are additive within proto 1
  (`AttachedRemote`, session rows, handshake counters).
- **Dashboard** (`dashboard.go`): bare `rc` on a TTY opens a
  compact alt-screen frame (states, sessions, one-key actions,
  1s refresh, terminal restored on every exit path). Attach/run/
  setup exit and exec the canonical command; pair/verify run
  full-screen; revoke asks confirmation. Non-TTY bare `rc`
  prints usage (never hangs). Opening it changes no exposure.
- **`rc on` completes activation**: starts the daemon if absent
  (launchd when installed, else detached daemon with data-dir
  log), prints remaining TTL in local time, tunnel and
  paired-device state, and guides to `rc pair` when no device
  exists. `rc off` with no daemon is an idempotent success.
- **Default TTL 4h → 24h** (finite max 24h unchanged, no silent
  renewal; enrollment lifetime independent). Trade-off: longer
  window = longer exposure of the gated listener; mitigated by
  single-device E2EE auth, read-only windows and instant `rc off`.
- **QR pairing by default** on TTY (`--link-only` opts out). The
  external `qrencode` path already feeds the payload via stdin
  (never argv); a vendored Go QR library was rejected as
  unnecessary dependency weight for an optional rendering aid —
  the link fallback is always printed.
- **`rc verify`** (`verify.go`): Level A isolated production
  stack with synthetic canaries (handshake/Mac-signature,
  encrypted ops both ways, tamper/replay/unauthorized
  rejection); Level B public-edge bundle + unknown-client
  rejection when exposed (boundary tap explicitly NOT TESTED —
  ingress targets the same loopback listener Level A proves);
  Level C phone connectivity OBSERVED from daemon state.
  PASS is printed only for checks actually executed.
- `rc remote -- <app>` was evaluated and rejected: the dashboard
  plus `rc on`/`rc run` already cover the flow with one fewer
  overlapping alias.
