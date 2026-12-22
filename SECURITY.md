# rc — Security Model and Threat Assessment (Release Candidate)

## Status

This is a feature-frozen release candidate. It implements device
authentication, explicit pairing/revocation, loopback-only daemon listeners and
optional remote paths (rc-managed or owner-run Cloudflare Tunnel with
end-to-end encryption, OpenSSH reverse-forwarded TLS 1.3, direct, or a
self-hosted relay). Three independent whole-system audits, two delta
reviews, and two closure delta reviews have been run against it;
physical iPhone acceptance is performed by the maintainer on their own
device before any stable release. Publication remains pending the
maintainer's explicit approval (the repository is not yet tagged or
published).
Security checks fail closed; no telemetry, analytics, external assets or automatic
updates exist.

**Native runtime update (feat/native-runtime):** the tmux backend is gone.
Each managed session runs under its own detached keeper process (private
0700 runtime dir, 0600 IPC socket, PTY + child + terminal emulator owned by
the keeper; see NATIVE.md). The threat rows below describe the current
keeper model: share pinning is keeper PID + start token + session ID +
creation time + name; paste markers are refused at server, backend and
keeper; terminal output reaches the browser only as SGR-styled snapshot
text from the keeper VT emulator (OSC/DCS dropped at the keeper). IPC
roles are self-asserted by same-uid clients — the 0700/0600 filesystem
boundary is the control, consistent with the same-user trust boundary
below; a malicious same-user process gains no privilege it does not
already have (it could signal sibling keepers directly). Managed
children never inherit `RC_*` variables. Legacy tmux-pinned shares in
old state files still load but never match and fail closed.

## Reporting vulnerabilities

Please report suspected vulnerabilities privately — do not open a
public issue with exploit details. Preferred channel: GitHub
Security Advisories/private vulnerability reporting on the public
repository. If that is unavailable, open a minimal public issue
asking for a private contact channel (no technical details in the
issue itself). Reports covering authentication/E2EE, the keeper IPC
boundary, tunnel process ownership, or the verifier/bundle trust
chain are especially valuable. There is no bug-bounty program; credit
is given in release notes with the reporter's permission.

## Assets and trust boundaries

- **Assets**: terminal output (may contain secrets/code), pasted prompts and
  keystrokes, control over shared agent sessions, keeper IPC sockets/state, device
  session tokens and state, integrity of the served UI/JS.
- **Trusted**: local OS user account (same-user processes can already access the
  keeper sockets, `~/.rc`, keychain and this daemon's files); installed Go toolchain
  and OpenSSH binaries; local browser on the Mac; the
  phone's OS/browser and passcode/biometric lock; user-provided relay host for
  **availability** (not plaintext, since TLS terminates on the Mac); user-provided
  TLS private key and trusted certificate chain.
- **Untrusted**: terminal output/pane content/session names (rendered as text only);
  HTTP request input, cookies/headers from unauthenticated clients; foreign browser
  origins; LAN/Internet clients; relay network observers; enrolled devices with
  expired/revoked credentials; third-party websites attempting DNS rebinding/CSRF.
- **Out of scope / not defended**: compromised Mac or iPhone, malicious browser
  extensions, root/kernel attackers, same-user malware already able to read memory/
  files/keeper sockets, OpenSSH/Go/browser vulnerabilities (patched system
  packages/toolchain assumed), physical device access without OS lock.

## Threat model and controls

| Threat | Actor / vector | Controls in RC | Residual / notes |
| --- | --- | --- | --- |
| Unauthenticated remote/local API access | Local process / LAN / Internet | Auth required for the app shell, all frontend assets and every web/API route; the only exception is the capability-gated enrollment surface; every other unauthenticated route returns one identical generic 404 (no redirect, no identifying metadata); `/api/` keeps generic 401 JSON; no listeners on non-loopback; tests disclosure matrix over all routes | Discoverability reduction is not authentication: security rests on the enrollment secret/capability, device cookie, expiry and revocation; any local same-user process can read cookie? Cookie is in browser only; state has only token hash; same-user can use admin socket/files by design |
| Enrollment theft/replay | Network observer / local user / browser history | Two independent 256-bit `crypto/rand` values: a path capability (server-verifiable gate for the enrollment page/assets, never consumed by GET/HEAD/prefetch) and a fragment secret (never sent in a URL); 5-minute TTL; atomic single-use under mutex; pair page scrubs capability+fragment from address bar/history immediately; enrollment rate limit 10/min; max 8 pending; only hashes stored (no capability/secret persisted); invalid/expired/fabricated/consumed/mismatched all return the identical generic 404; tests replay/expiry/race | Terminal output of `rc pair` includes the link by necessity; protect terminal/log screenshots; capability is visible in same-machine proxy/tunnel request-path logs (single-use, 5-minute, useless after enrollment/expiry); the fragment secret is sent once in the enrollment POST body over the configured TLS transport, so the TLS-terminating edge (or the same-machine loopback hop in certificate-free proxy mode) sees that one body — rc never logs it and it never appears in a URL, but external proxy/edge body logging is outside rc's control and the terminating edge is trusted for that single request; the fragment additionally carries the Mac Ed25519 identity public key and the pair page verifies the server's enrollment signature, so endpoint substitution at pairing time is detected (fingerprint also printed by `rc pair`) |
| Enrollment brute force | Remote client / local process | 256-bit capability and secret + 5m TTL + 10/min global rate + 429; failed JSON/mutation headers folded into the same generic 404 before consume | Global limit can temporarily deny legitimate pairing during abuse (availability tradeoff); no per-IP due loopback tunnel source |
| Device credential theft | Filesystem reader / log reader / XSS | Only SHA-256(token) in state.json 0600 in 0700 dir; raw token only in `HttpOnly; SameSite=Strict` cookie (Secure on TLS); no JS/localStorage/sessionStorage/service worker; no token in URLs/logs; strict CSP/no innerHTML; tests raw-token-not-in-state and log-secret scan | Same-user filesystem/browser compromise can read cookie/process memory; TLS terminates on Mac so relay cannot read cookie |
| CSRF / cross-origin / DNS rebinding | Malicious website / malicious page / rebinding DNS | Host allowlist (loopback + configured public hosts, exact); Origin header required and exact on mutations; missing/mismatched Origin rejected; `X-RC-CSRF: 1` custom header forces CORS preflight; JSON Content-Type required; no CORS headers/OPTIONS; SameSite=Strict; tests Host/Origin/CSRF/CORS | P0-style local HTTP has no TLS; browser cross-origin protections still apply; local same-user curl can call API with stolen cookie only |
| Session data leak / unauthorized session | Enrolled device asking for another session | Explicit share list; each share pinned to keeper PID + start token + session ID + creation time + name; revalidated from live metadata every request/poll and immediately before input; list filters; missing/unshared/renamed/recreated return 404; tests isolation+rename+reuse | Authorized device can read/control all explicitly shared sessions; share management is local CLI only |
| Session/pane identity reuse | Session recreated/renamed or keeper restarted (PID reuse) | Identity includes keeper PID + process-start token, session ID, session_created and name; recreated same-name session not auto-shared; re-share explicitly; stale metadata detected via token mismatch and never acted on | A recreated session reusing name+creation second is still distinguished by keeper PID/token; same-session identity assumed trusted |
| Command/argument injection | Session names, paste text, keys, PID, config paths, launch env hand-off | All subprocesses argv-only (`exec.CommandContext`); `rc run` execs the user command directly with its original argv (no shell wrapper, no interpolation); session IDs validated (`24-hex`, legacy `$N` accepted only for state loading); names compared in Go never interpolated; paste/key input travels as framed IPC payloads; key whitelist; PID parsed integer and matched only against rc-managed sessions; keeper launch env travels in a one-shot 0600 file deleted at startup; tests malicious session name/paste/PID | Config paths trusted user files; `rc run` user command/args intentional; same-user processes are within the trust boundary |
| Terminal escape/control injection | Pasted text / terminal output | Keeper VT emulator consumes OSC/DCS/APC (clipboard/hyperlink payloads dropped, never proxied); snapshots carry SGR CSI only; CR and NUL rejected server-side; multiline requires target bracketed paste; bracketed-paste markers in pasted text refused at server, backend and keeper (defense in depth); paste arrives as one atomic IPC unit, never appended Enter; tests ESC/CR/NUL/control bytes and bracketed markers | Target app receiving bracketed paste content is trusted to handle it; local terminal user can still type control chars directly |
| Stored/reflected XSS in UI | Terminal output, session/device names, API errors | JSON encoding; all untrusted DOM writes via `textContent`/text nodes; ANSI SGR styling rendered only as validated `element.style` values on created spans (OSC/hyperlinks/clipboard ops dropped, malformed sequences ignored, segment-count fallback to plain text); no `innerHTML`/`eval`/`Function`/`document.write`; strict CSP `default-src 'self'`, `script-src 'self'`, no inline; `nosniff`; pair page/PWA static checks; tests untrusted `<script>`/img output and hostile ANSI fixtures | Browser/CSP engine trusted; no third-party scripts; no service worker cache |
| Device revocation lag / stale streams | Revoked/expired device | Store mutations are transactional (copy + save + commit, rollback on persistence failure; single-save `Off`); inputs queue outside `authGate` (deduper → input lock → gate order) so revoke never waits behind queued input — queued requests re-authenticate under the gate and are rejected before executing, while an input already executing in the keeper may complete (≤ its bounded write); revoke then removes the device and closes streams; SSE loop prioritizes revoked/expiry/done checks and re-authenticates before consuming/writing an event; expiry timer closes SSE at ExpiresAt; failed persistence returns an error with no partial state change (operator retries; device/stream remain consistent); tests rollback, revoke during SSE/input, expiry, post-revoke/off stream behavior | Already-executed input before revoke call cannot be un-sent; persistence failure means revocation did **not** happen and CLI reports failure; in-flight SSE write may complete concurrently; operator must retry |
| Input replay / duplicate execution | Reconnect, retry, browser/network ambiguity | No persisted queues or automatic replay; UI never auto-retries; composer preserved; explicit feedback distinguishes rejected vs uncertain; optional `X-RC-Request-Id` bounded TTL deduper waits on concurrent duplicate and records only success; per-session input mutex; tests duplicate concurrent same-id executes once | If client loses response after execution and manually retries with a new id, text can duplicate; UI warns to check terminal; local input is not atomic with remote input |
| Daemon crash/restart/shutdown harms sessions | Daemon lifecycle | Daemon owns no PTYs or children; it only proxies IPC to keepers; bounded Stop cancels HTTP/hub, force-closes listeners/connections after a short grace, removes socket and releases flock; managed-mode cloudflared is supervised only when tunnel_mode=managed (external transports remain unsupervised); tests shutdown/restart/repeated TLS/stalled poll preserve sessions and complete within context | Mac reboot does NOT preserve sessions; killing a keeper kills its child (documented, accepted failure domain) |
| Remote transport plaintext/tampering | Network attacker / malicious relay / Cloudflare edge | Daemon binds loopback only (plus configured direct listeners behind the exposure gate); the plain HTTP listener is bound only in local-only mode and accepts loopback Host names only; public Host names require a Mac-terminated HTTPS TLS 1.3 listener (`tls_listen` behind an opaque relay, or gated `direct_listen`) with validated cert/key covering hosts, key regular/owned/0600, no `InsecureSkipVerify`. TLS listener Host allowlists exclude loopback names. There is no reverse-proxy mode: no configuration derives scheme/`Secure` from forwarded headers, and `X-Forwarded-*`/`Cf-*` headers are never trusted. Remote listeners require `require_pop=true` and `max_devices=1`. **Cloudflare Tunnel (optional, external):** ingress must target `https://127.0.0.1:8788`; `cloudflared` validates origin cert (`caPool` for Origin CA, never `noTLSVerify`); Cloudflare edge terminates browser TLS and is trusted there; Access optional; rc device auth still required; user owns account/domain/tunnel/credentials outside repo. **External OpenSSH (not supervised):** user runs `ssh -R ... 127.0.0.1:8788`; relay forwards only TLS ciphertext; README documents strict host key/BatchMode. Both reject untrusted CA/hostname mismatch/TLS1.2; tests cover TLS verification and plain-HTTP public Host rejection. With `require_pop`, every API request (reads and streaming included) additionally requires a signature from the device's WebCrypto key, so a stolen cookie alone grants nothing; PoP does not encrypt payloads, so confidentiality against a terminating relay still requires the opaque-TLS (SSH/WireGuard) transports | Cloudflare/relay/SSH server controls availability/traffic volume and edge metadata; Cloudflare can see HTTP at its edge in that mode; external `ssh`/cloudflared lifecycle is user-managed; DNS/cert/tunnel/Cloudflare credentials are deployment responsibility and stay outside repo; local HTTP loopback not TLS and must never be forwarded; stack vulnerabilities out of scope |
| Resource exhaustion / DoS | Many clients, huge bodies/pane output, slow clients, brute force | Loopback bind; shared TCP connection semaphore (`max_connections`, rejects excess close); SSE max clients 503; body max 64 KiB (paste text 48 KiB); capture max lines 2000 + tail 256 KiB; keeper snapshot clamp 256 KiB; HTTP header/read/idle timeouts; SSE write deadline 10s; bounded hub channels (latest-wins); rate limits (enroll 10/min, auth failures 30/min, API 600/min global); bounded state/rate maps/dedupe; tests caps/limits/truncation/concurrency/rate limiters | Global rate limits can affect legitimate clients under abuse; attacker with valid device can consume bounded resources; no per-device quotas beyond global connection/SSE caps |
| Credential/session/log leakage | Files, logs, browser storage, crash artifacts | State/config/socket/env files 0600 in 0700 dir; fail closed on looser permissions; raw tokens never logged/stored; `rc pair` code not logged by daemon; log secret scan test; debug logging redacts env/user args; no telemetry/external assets; no service worker | `rc pair` displays link on terminal by design; daemon.log available to same user; crash dump/core memory out of scope |
| Lifecycle/install abuse | Local user / installer | Install no sudo/root; only `~/.local/bin/rc`, `~/Library/LaunchAgents/dev.rc.daemon.plist`, `~/.rc`; atomic binary copy; launchd runs user label with Umask 077; uninstall default preserves state; `--purge` preflights canonical path and refuses `/`, system roots, home/cwd ancestors, symlinks, unapproved names, and partial removal before validation; fake launchctl tests | User launching `rc install` trusts repo/binary and current PATH/Go toolchain; relay/DNS/cert setup external |
| Supply chain/dependencies | Third-party code | Two direct vendored Go modules (`github.com/coder/websocket`, `github.com/flynn/noise`) plus indirect `golang.org/x/crypto`/`golang.org/x/sys`, exact versions pinned by `make deps-check`; zero npm/frontend packages; assets embedded; no CDN | Go stdlib/toolchain, OpenSSH, macOS are system trust; no `govulncheck` installed in environment |

## Authentication, authorization and credential lifecycle

1. **Pairing**: local `rc pair` over 0600 Unix socket calls admin `/admin/pair`.
   Daemon generates two independent 32-byte secrets (`crypto/rand`, base64url):
   a **capability** stored (as hash) in an in-memory single-use enrollment
   record, and an enrollment **secret** whose hash is stored alongside it;
   5-minute TTL; max 8 pending; expired purged; `rc off` clears. The link is
   `public_url + /pair/<capability>#<secret>.<macPub>`: the capability in the path is
   server-verifiable so the enrollment page and its capability-scoped assets
   are served only for a live enrollment, while the secret starts in the URL
   fragment so it never appears in a URL path, query or log; the pair page
   sends it exactly once in the enrollment POST body over the configured TLS
   transport (in tunnel mode the TLS-terminating edge sees that one body, as
   it does the device cookie on later requests; in certificate-free proxy
   mode it crosses the same-machine loopback hop in plain HTTP). rc makes no
   claim about external proxy/edge logging of request bodies: the
   terminating edge is trusted for that single enrollment request. The pair page scrubs
   both values from the address bar and history entry with
   `history.replaceState` immediately after reading them.
2. **Enrollment**: POST `/enroll/<capability>` from the capability-gated pair
   page requires Origin, CSRF header, JSON Content-Type, valid name (≤64
   runes, no controls) and the fragment secret; enrollment rate-limited
   globally (10/min). Redemption is atomic under the store lock (capability
   lookup, expiry check, constant-time secret-hash comparison, delete before
   device creation, restore only on persistence failure), so concurrent
   attempts produce exactly one device. GET/HEAD on pair/enroll routes never
   consume the enrollment (prefetch/link-preview safe), and a mismatched
   secret or invalid name does not consume it either. Every failure before
   successful redemption — invalid, expired, fabricated, consumed, mismatched
   secret, malformed body — returns the identical generic `404 Not Found`.
   The pair page also generates a non-extractable P-256 WebCrypto key pair
   (point 10), submits the public key with enrollment, and verifies the
   server's Ed25519 enrollment signature against the pinned Mac identity
   in the fragment before accepting the session; the device record then
   stores the public key. In `require_pop` mode an enrollment without a
   valid public key is rejected (fail closed, generic 404). With
   `max_devices` set (single-owner mode), enrollment at the active-device
   cap is rejected with the same generic 404 without consuming the
   capability; device replacement is authorized only locally (`rc revoke`,
   or `rc pair --replace` which revokes the oldest device and closes its
   streams). There is no web-side device management.
   New device gets `dev-<random>` ID and 32-byte session token; only SHA-256
   token hash persists; cookie `rc_session` Value=raw token, Path=/,
   HttpOnly, SameSite=Strict, Secure iff request TLS, Max-Age/Expires=
   device expiry (default 10 days, configurable 1..30 days).
3. **Authenticated-only surface**: the app shell (`/`), CSS, JS, manifest and
   icons are served only with a valid persistent device cookie. Every other
   unauthenticated request (root, old/pair paths without a live capability,
   assets, unknown routes) returns the same generic `404 Not Found` with no
   redirect and no identifying metadata; all responses carry
   `Cache-Control: no-store`, `Referrer-Policy: no-referrer` and
   `X-Robots-Tag: noindex, nofollow, noarchive`. This reduces service
   discoverability only — it is not an authentication mechanism. Documented
   infrastructure limitations: the path capability appears in request paths,
   so same-machine proxy/tunnel access logs may contain a single-use,
   5-minute capability; and the secret is visible once — inside the
   enrollment POST body — to the TLS-terminating edge (or on the plaintext
   same-machine loopback hop in certificate-free proxy mode). It never
   appears in any URL and rc never logs it; external body logging by the
   terminating infrastructure is outside rc's control. The fragment also
   carries the Mac's Ed25519 **identity public key** (`<secret>.<macPub>`):
   `rc pair` prints its fingerprint on the terminal, and the pair page
   verifies an Ed25519 signature over the enrollment response, aborting
   enrollment on mismatch or a missing signature whenever a Mac key is
   pinned (fail closed) — the QR/terminal channel is local, so a network
   attacker cannot substitute a different endpoint's key at pairing time.
   The sole exception is a browser whose WebCrypto has no Ed25519 at all:
   verification is then impossible, the page warns, and enrollment
   continues over TLS (an attacker cannot induce that condition without
   already controlling the delivered JS).
4. **Requests**: `store.Authenticate` hashes cookie and rejects missing/malformed/
   unknown/expired tokens (fail closed). Middleware records auth failures (30/min
   global) and returns 401/429. When PoP applies (point 10) the request must also
   carry a valid signature over method, path, body hash, device ID, challenge
   nonce and daemon boot ID; the nonce is single-use. Mutations re-auth under
   `authGate.RLock` and again under session lock before keeper execution. Admin
   routes are not installed on TCP.
5. **Revocation**: `rc revoke ID` (unique prefix/full) or `rc off` acquires
   `authGate.Lock` (waits for in-flight mutations), updates persisted state, closes
   matching stream channels (`revocationHub.revokeDevice/revokeAll`), returns.
   Active SSE handlers return immediately; token no longer authenticates. `rc off`
   also clears shares and pending enrollments; managed sessions remain.
6. **Expiry**: devices fail auth after `ExpiresAt`; active SSE sets a timer until
   expiry and closes; `rc devices` marks expired. Re-pair/revoke removes records.
7. **Storage**: `~/.rc` 0700, `state.json`/`config.json` 0600 atomic writes
   (temp file synced, renamed, parent directory synced). If the directory
   sync fails after a successful rename the new content is already visible,
   so store mutations commit that visible state instead of rolling back to a
   snapshot disk no longer holds — a consumed enrollment or revocation is
   never resurrected in memory; only crash durability of that one rename is
   uncertain (`errSyncUncertain`, fault-injection tested). Pre-rename
   failures still roll back transactionally. Loose
   permissions cause startup/load error with chmod remediation. State JSON rejects
   malformed/duplicate/unknown fields and versions; `rc uninstall --purge` removes
   data only after safe-path checks.
8. **Local administration**: Unix socket `~/.rc/rc.sock` mode 0600 in 0700 dir;
   CLI refuses non-socket, non-0600 or wrong-owner sockets. Server `prepareSocket`
   refuses a live daemon and non-socket path, removes stale socket after failed
   dial; socket removed on shutdown only if owned. Admin handler has bounded body
   parsing, strict JSON and no terminal-content logging. Root/same-user access to
   files/socket is outside the boundary.
9. **WebAuthn/passkeys/mTLS**: evaluated; not implemented in this candidate (no
   partial stack, no custom biometric protocol). Passkeys are a documented future
   enhancement; mTLS rejected for Safari/iPhone certificate UX. The server never
   receives biometric data.
10. **Device-bound WebCrypto proof of possession** (implemented; see PLAN.md
   "P0 — Relay confidentiality"): at enrollment the pair page generates a
   P-256 ECDSA key pair with WebCrypto (`extractable=false`), keeps the
   private key and device ID only in IndexedDB, and submits the public key
   (SPKI DER, base64url) with the enrollment POST. One browser profile
   holds one device key (the most recent enrollment from that browser);
   pairing another device from the same browser reuses that key and
   repoints the record — revoke the superseded device on the Mac. Every
   `/api/*` read and mutation —
   including the streaming snapshot channel (now authenticated `fetch`
   streaming, no cookie-only `EventSource` path) — is then signed: the
   client fetches a server-issued, single-use, 60-second challenge
   (`GET /api/challenge`, cookie-authenticated bootstrap) and signs the
   canonical string `rc-pop-v1\nMETHOD\nPATH\nhex(sha256(body))\ndeviceID\nnonce\nboot`
   where PATH includes the query string when present.
   The server consumes each nonce once, per daemon boot, under lock.
   Enforcement is a server-side decision with **no downgrade**: PoP is
   required when the device has a registered public key, or for all
   devices when `require_pop` is set in config (in which case enrollment
   without a key is rejected). A stolen cookie alone therefore cannot
   read or mutate; PoP failures return 401 with `X-RC-PoP-Required: 1`.
   There is no insecure key recovery and no cookie-only fallback once a
   device is bound. Together with the locally stored key record, that
   header lets the UI present lost-key guidance (revoke + re-pair) instead
   of a generic auth error. (The header also reveals PoP-required status
   to any cookie holder — post-authentication only.)
   `rc pair --qr` only renders the existing enrollment link via the optional
   external `qrencode` tool; the QR fragment additionally carries the Mac
   identity public key (point 1) so pairing-time endpoint substitution is
   detectable. PoP proves key possession; it does not encrypt payloads —
   confidentiality against a TLS-terminating relay still requires the
   opaque-TLS transports in the next section.

## Remote transport security model

`rc` is fully functional without any tunnel. Remote exposure is off by
default and enabled explicitly (`rc on`, finite TTL). Two tunnel
ownership modes exist: **managed** (rc owns one `cloudflared` child
process) and **external** (owner-run tunnel); other transports below
remain owner-managed. Documentation uses generic placeholders (`rc.example.com`,
`YOUR_DOMAIN`, `YOUR_TUNNEL_NAME`, `YOUR_TUNNEL_UUID`, `YOUR_SSH_USER`); no
personal domains, emails, tunnel UUIDs, credentials, absolute home paths or
machine-specific infrastructure belong in source, tests, docs, examples or Git
history. Machine-specific configuration and credentials live outside the repo.

- **Cloudflare Tunnel Free (optional, external)**: user creates and
  owns account/domain/tunnel/credentials/DNS/ingress/service; in external
  mode `rc` never creates tunnels, edits DNS, or starts `cloudflared`
  (managed mode below is the exception: it orchestrates the owner's own
  account via the official CLI and owns the resulting process). README
  covers install/login/create/DNS/ingress/validation/Access; the recommended
  lifecycle is a foreground `cloudflared tunnel run` (Ctrl+C stops it), with a
  persistent LaunchAgent documented only as an optional advanced alternative.
  Ingress must target the Mac loopback HTTPS listener (`https://127.0.0.1:8788`)
  with a certificate covering the public host; `cloudflared` validates it (public
  roots or Cloudflare Origin CA via `originRequest.caPool`; `noTLSVerify` is not
  permitted). Browser requests arrive over TLS (`r.TLS != nil`), so cookies are
  `Secure`, HSTS and HTTPS Origin/Host checks apply. **Trust boundary:** Cloudflare
  terminates browser TLS at its edge and can observe HTTP/metadata; Cloudflare is
  trusted for the edge in this mode. Cloudflare Access is optional
  defense-in-depth and never replaces rc device auth. `rc` ignores `Cf-*` and
  forwarded headers; no header-trust path exists. **Relay confidentiality
  (P0):** because the edge terminates TLS and delivers the JS client, this
  mode trusts the relay with plaintext *and* with client integrity.
  Device-bound proof of possession (`require_pop`, point 10) is implemented
  and stops a stolen cookie from being replayed elsewhere, but it does not
  encrypt payloads and cannot protect against a relay that tampers with
  delivered JS, so this mode remains **not approved for confidential
  sessions**; use the opaque-TLS transports below (PLAN.md "P0 — Relay
  confidentiality"). Application-layer encryption inside relay-delivered
  JS would not fix an actively malicious relay and must not be described
  as end-to-end encryption against one.
- **Managed Cloudflare Tunnel + E2EE (recommended).** With
  `tunnel_mode=managed`, rc spawns the owner's cloudflared binary
  (`cloudflared tunnel --config <tunnel_config> run`) whose ingress
  forwards the public hostname to the loopback `e2ee_listen` port.
  Only E2EE ciphertext frames and the public signed bundle cross
  the tunnel; terminal plaintext never leaves the Mac. Trust
  rests on the pinned Mac identity, transcript-bound handshake,
  and signed-bundle verification — not on Cloudflare: a passive
  relay learns metadata only (timing, sizes, IPs); an active relay
  cannot read, forge, or inject frames (AEAD + replay protection),
  and can at most deny service or attempt bundle freeze (bounded
  by the per-device version floor and bundle SHA pin). Process
  safety: rc records pid + start token + binary path in a 0600
  state file and signals only that verified pid/process handle
  (SIGTERM, then SIGKILL after grace); token mismatch means never
  signal, and an orphan whose executable cannot be confirmed is
  left in place with manual-cleanup guidance rather than deleted.
  Unexpected tunnel exit disables exposure fail-closed. The
  generated `cloudflared.yml` contains paths and the tunnel UUID,
  never key material; credentials stay in the file cloudflared
  itself wrote under `~/.cloudflared/`. Guided creation
  (`rc setup e2ee --create-tunnel`) shells out to the official
  cloudflared CLI for login/create/DNS — account and zone
  ownership cannot be bypassed and are never faked.
- **Verifier hosting (GitHub Pages or any static host).** The
  bootstrap verifier (`docs/` in this repo, byte-identical to
  `verifier/`) is served from its own origin, separate from the
  tunnel origin, and must be able to run on a plain static host.
  **Origin isolation warning:** browser origins are scheme+host,
  not path. A GitHub Pages *project* site
  (`https://<user>.github.io/<repo>/`) shares its origin with every
  other Pages repo on that account — sibling sites' JavaScript can
  read/overwrite this origin's IndexedDB (`rc-verifier` pins and
  the `rc-device-key` store holding the device signing key
  handle) and can register a Service Worker that intercepts the
  verifier. The official verifier is served from the dedicated
  single-purpose `rc-term` organization
  (`https://rc-term.github.io/rc/`); no unrelated or untrusted
  Pages content may be hosted under that organization, ever.
  Self-hosters must apply the same rule to their own origin: use a
  `*.github.io` project site only when the account hosts no other
  Pages sites; otherwise bind a dedicated custom domain (or a
  dedicated single-purpose account/host). `rc doctor`
  warns when `verifier_url` is on `*.github.io`:
  no server-side code, headers, or cookies are required by the
  page itself (the meta CSP in `index.html` carries the policy;
  static hosts such as GitHub Pages cannot set response headers,
  so header-only directives like `frame-ancestors` are
  unavailable — `boot.js` additionally refuses to run embedded).
  **Trust assumption, stated plainly:** the verifier host must
  deliver the honest bootstrap. A compromised verifier origin can
  ship a malicious bootstrap and defeat the client; rc claims no
  resistance to that compromise. What the host cannot do is
  silently mutate the *bundle*: the manifest is Ed25519-signed by
  the pinned Mac key and the bundle hash is verified before
  execution. No analytics, fonts, trackers, or CDN dependencies
  are loaded by the verifier or the bundle.
- **No reverse-proxy mode; HTTPS origin only.** Earlier versions offered an
  opt-in `reverse_proxy` mode (plain loopback listener behind a same-machine
  TLS-terminating proxy). It was removed in the security consolidation: any
  terminating proxy sees plaintext and delivers the JS client, and the mode
  silently weakened the mandatory factor stack. Configs still carrying
  `"reverse_proxy": true` now fail closed at load (strict unknown-field
  decoding; `rc doctor` names the fix). The plain HTTP listener is bound
  only in local-only mode and is not bound at all when a remote TLS listener
  is configured. Same-machine tunnels must target the verified HTTPS
  loopback origin; since a terminating edge already sees plaintext at its
  edge, the loopback TLS hop is defense-in-depth rather than protection
  against that edge — confidential sessions require the opaque transports.
- **Finite, unified exposure (consolidation).** One gate governs direct
  IPv4/IPv6 and `tls_listen` alike: default-off at every daemon start,
  finite TTL by construction (default 4h, max 24h, no indefinite path),
  generation-guarded expiry plus a wall-clock watchdog for sleep. While
  off, the underlying listening sockets are closed (not merely refusing
  accepts) and outstanding PoP challenges are invalidated; queued writes
  re-check authorization under the auth gate and observe
  revocation/expiry/read-only transitions before executing.
  `--read-only` windows refuse paste/keys server-side (reads/streams
  unaffected; streams also stop at the wall deadline within one keepalive
  interval). Independently launched helpers (`rc relay connect`, `rc ddns`,
  `ssh -R`, `cloudflared`) are not managed by the daemon and are not
  claimed to stop on `rc off`; while exposure is off their traffic reaches
  a closed socket and authenticates nothing.
- **Single-owner state reconciliation.** With a remote listener configured,
  daemon startup clamps legacy device expiries to 30 days and revokes all
  but the newest active device when more than `max_devices` are active, so
  upgraded installs cannot silently keep the excess devices or
  decade-long expiries that pre-consolidation defaults allowed. Protocol
  versioning is single-version and fail-closed (`rc-pop-v1` plus persisted
  per-device `proto_version`/`key_alg`; mismatch requires re-pairing; no
  negotiation, no config knob). Device activity is recorded only after
  successful PoP verification, never via the cookie-only challenge
  bootstrap. The opaque relay requires tokens with 32 bytes of material
  (refused at CLI startup otherwise), rate-limits control-port auth
  failures per source IP (5/min → 60s block, capped table), and refuses
  non-loopback targets with no override flag.
- **External OpenSSH reverse forwarding + TLS on Mac (documented, not supervised;
  the recommended confidential deployment)**:
  user runs `ssh -N -T ... StrictHostKeyChecking=yes ... -R <relay>:127.0.0.1:8788`
  (or their own LaunchAgent). rc provides only the loopback TLS 1.3 listener;
  relay forwards opaque TLS bytes and cannot substitute the frontend/read
  prompts. Combined with `require_pop` (point 10) this gives genuine
  end-to-end TLS confidentiality and integrity to the Mac plus device-bound
  proof of possession; the pair-time Mac identity pinning additionally
  detects endpoint substitution during enrollment. The integrated SSH
  supervisor/config/status/doctor code and tests were
  removed after external review to reduce lifecycle/shutdown/argument surface;
  `rc` does not supervise or kill external `ssh`/`cloudflared`.
- **Direct listener (`direct_listen`, opt-in; zero infrastructure)**:
  a non-loopback TLS 1.3 listener (IPv6 wildcard/global literal, or a LAN
  IPv4 literal behind a manual router forward such as MAP-E inbound) that
  **starts gated off at every daemon start** and accepts connections only
  after `rc expose on` via the local admin socket; `rc expose off`
  immediately refuses new connections (already-established streams end
  naturally or via `rc revoke`/`rc off`). Config validation requires TLS
  cert/key, matching public hosts, and `require_pop`; Host/Origin/PoP
  checks are identical to other listeners. Router firewall/forwarding
  remains the owner's boundary (rc creates no PCP/UPnP mappings); the
  gate protects against accidental auto-exposure after reboot. Optional
  foreground `rc ddns` publishes the stable (non-temporary) IPv6 (and
  optionally egress IPv4) via a least-privilege provider token stored in
  the 0600 config; token theft permits DNS hijack of the owner's name
  (phishing/DoS) but not rc access (TLS + PoP + pair-time pinning).
- **Self-hosted opaque relay (`rc relay`, opt-in)**: the Mac dials out to
  a user-hosted relay over a fingerprint-pinned TLS control channel with
  HMAC challenge-response (token from the environment only); the relay
  signals per-connection openings and splices raw TCP bytes to fresh
  dial-back streams that the connector splices to the Mac loopback TLS
  listener. The relay terminates no phone TLS and logs no payloads; it is
  trusted for availability and connection metadata only. Bounded
  pending/streams, idle deadlines, half-close propagation.
- **Rejected/other options**: custom transparent TLS relay (more code/relay trust
  and TLS-termination risk), WireGuard (mature but system app/endpoint and
  NAT/relay requirements; optional deployment, not built in), Web Crypto
  application-layer *encryption* over TLS (custom protocol risk; the
  implemented PoP signing uses only standard challenges/signatures and
  encrypts nothing).
- **Local transport**: loopback HTTP listener accepts loopback Host names only and
  is for local browser use; cookie is not `Secure` over plain HTTP and must never
  be exposed through tunnels/LAN; rc refuses non-loopback binds. HTTPS listener
  requires TLS 1.3, validated cert/key (key regular, owner match, no group/world
  bits), host coverage; HSTS is sent over TLS; non-loopback `public_url`/public
  hosts require HTTPS.

## Security invariants

1. Fail closed on missing/invalid/expired/revoked auth, invalid Host/Origin/CSRF/
   content-type, invalid IDs/keys/config/state, loose file/key permissions,
   trailing config/state data, or unknown session/share identity; missing and
   forbidden sessions both return 404.
2. Default network listeners bind literal loopback (`127.0.0.1`/`::1`), verified
   after bind; the only exceptions are explicit opt-ins: `direct_listen`
   (one gated public TLS listener that starts **disabled** on every daemon
   start and serves nothing until `rc expose on`; `rc expose off` also closes
   live keep-alive/SSE connections) and `rc relay serve` (opaque TCP splicer
   that never terminates TLS). Plain HTTP accepts loopback Host names only;
   public Host names require the TLS listener; local admin only on
   filesystem-protected Unix socket with a daemon flock.
3. Session identity is pinned (keeper PID + start token + session ID + creation
   time + name) and authorization is rechecked live before capture/paste/keys
   and on each poll; `rc run` shares the exact captured identity, never a
   re-resolved name.
4. No shell/interpolation of untrusted values; explicit argv (`rc run` execs
   the user command directly); keepers expose no network surface and no
   process-launch API — remote clients can only drive sessions the owner
   launched locally with `rc run`.
5. Never attach/resize/rename/kill/create unrelated sessions or processes;
   each keeper owns exactly its own PTY + child; daemon owns no session
   lifecycle and its death cannot terminate a managed CLI.
6. Paste: one atomic IPC unit, keeper-side bracketed-paste wrap under lock,
   marker payloads refused at server/backend/keeper, no Enter appended,
   CR/NUL rejected, multiline requires bracketed paste; keys only
   whitelisted names; every input unit is acked (accepted/refused) so
   nothing is silently dropped as delivered.
7. Untrusted output/names rendered only via JSON + `textContent`; CSP/no inline/no
   external assets; no service worker caching of terminal/auth data.
8. No credentials in logs, state plaintext, query strings, browser storage or
   localStorage; enrollment secret only in the URL fragment/`rc pair` stdout
   and, once, in the enrollment POST body (never in a URL or rc log) and the
   single-use path capability only in the printed link (and potentially
   same-machine proxy/tunnel path logs); state hashes tokens and enrollment
   values; raw device tokens only in HttpOnly cookie; debug logs redact secrets.
9. Revocation/expiry closes active streams (prioritized checks/re-auth before
   consuming/writing events) and blocks further input; store mutations are
   transactional and roll back on persistence failure (error means no change);
   no automatic replay of input; dedupe keys are bound to device+request ID and
   action/session/payload fingerprint (different input => conflict), only
   successful results cached.
10. Bounded resources everywhere: connections, SSE clients, body/capture size,
    lines, keeper bounds (queue/ring/snapshot), write deadlines, rate limits, channel size 1 latest-wins,
    state/config/env/cover limits.
11. TLS only via stdlib with MinVersion TLS 1.3, validated key/cert/host coverage,
    private key regular/current-owner/no group/world bits, no `InsecureSkipVerify`
    (single exception: the opaque-relay connector pins the relay certificate by
    SHA-256 fingerprint via `VerifyPeerCertificate`, still enforcing the
    CertificateVerify proof of key possession);
    external OpenSSH instructions require strict host checking/BatchMode. No custom
    cryptographic protocol: TLS from stdlib, Ed25519 (pair-time Mac identity) and
    ECDSA P-256 (device proof of possession) from stdlib/WebCrypto with
    server-issued single-use challenges; the TLS/PoP transports add no
    application-layer encryption. The optional E2EE mode (`e2ee_listen`,
    independently hosted verifier) additionally encrypts payloads
    end-to-end (Noise NN + AES-GCM) so the relay only carries ciphertext;
    the plain HTTP/PoP modes above do not.
12. Bounded shutdown/restart (short graceful drain + forced close; hub context)
    does not touch keeper sessions; machine reboot limits documented honestly.
13. Automatic router mappings are opt-in (`pcp_enabled`) and exist only
    while exposure is on: RFC 6887 MAP requests to the default gateway with
    capped lifetimes (<=30m), persisted nonces (0600), epoch-divergence
    recreation, best-effort delete on expose end, and full sanity checks on
    unauthenticated LAN replies (exact gateway source, nonce/protocol/port
    binding, globally routable assigned address, IPv6 assigned==internal).
    Assigned addresses are never auto-trusted into DNS. UPnP is not
    supported; NAT-PMP is deferred pending home-router probe evidence.
14. Exposure TTL is server-enforced with a generation-guarded monotonic
    timer plus a wall-clock watchdog (macOS sleep freezes monotonic
    timers); expiry runs the full teardown atomically (gate, live
    connections, PCP mappings) and PCP renewals re-check liveness before
    sending. The gate starts disabled at every daemon start and after
    reboot, with or without a TTL. Public and loopback connection
    budgets are separate semaphores so public floods cannot starve local
    access. `rc off` disables exposure immediately along with devices
    and shares. The relay connector refuses non-loopback targets by
    default and pins the resolved target IPs at startup in a single
    lookup (no DNS rebinding); the relay caps pending entries per
    source IP (4) and promoted streams per source IP (16 of 64), and
    releases pre-auth handshake slots the moment a connection
    authenticates. A sustained unauthenticated flood on the control
    port can still delay a fresh connector registration (slots churn
    on the 15s pre-auth deadline; the connector retries), but cannot
    starve authenticated streams or pivot beyond the single pinned
    target.

## Security test matrix (automated)

| Area / threat | Tests |
| --- | --- |
| Auth bypass, cookies, enrollment replay/expiry/rates, device expiry/revocation, logs | `TestAuthEnrollmentAndSessions`, `TestAuthFailureRateLimit`, `TestEnrollmentRateLimit`, `TestBogusEnrollmentsDoNotConsumeRateBucket`, `TestPairQRCode`, `TestLifecycleCommandsRejectExtraArgs`, `TestLogsContainNoSecrets`, `TestStoreEnrollmentDeviceLifecycle`, `TestStoreEnrollmentLimitsAndNames`, `TestRevokePersistenceFailureIsTransactional`, `TestConsumeEnrollmentRollbackOnPersistenceFailure`, `TestAuthenticateLastSeenRollbackOnPersistenceFailure` |
| Authenticated-only surface, capability gating, disclosure indistinguishability, concurrent consumption | `TestUnauthenticatedDisclosureMatrix`, `TestEnrollmentConcurrentConsumption`, `TestStaticAssetsAndHeaders`, `TestReverseProxyMode`, `TestCaptureIncludesANSIStyling`, `TestUntrustedTerminalOutput` |
| CSRF/Origin/Host/CORS/API validation | `TestHostOriginCSRFAndValidation`, `TestStaticAssetsAndHeaders`, `TestHostOriginHelpers` |
| Session auth/isolation/identity pin/rename/reuse | `TestSessionsIsolationRenameAndReuse`, `TestStoreShareIdentityPin`, `TestMaliciousSessionNameIsData` |
| CLI/admin/local socket perms, attach PID, restart persistence, off, exact identity, bounded shutdown | `TestDaemonAdminLifecycle`, `TestAdminAttachPIDAndErrors`, `TestAdminExactShareIdentity`, `TestAdminSocketClientSafetyAndStale`, `TestDaemonRestartPreservesDevicesSharesAndSessions`, `TestDaemonAttachAndUnshareCommands`, `TestCLICommandsWithoutDaemon`, `TestDaemonStopBoundedWithStalledPoll`, `TestDaemonTLSRepeatedShutdown`, `TestDaemonStartReleasesLockOnUnixListenFailure`, `TestWaitForDaemonGoneStaleSocket` |
| Terminal safety, injection, paste/control/bracket/keys, dedupe/concurrency, transactional state | `TestTmuxPasteKeysAndInjection`, `TestPasteAndKeysAPI`, `TestInputDedupeAndSerialization`, `TestConcurrentRequestsAndBuffers`, `TestTmuxCaptureBounds`, `TestTailBuffer`, `TestTrimTailLines`, `TestRedactDebugArgs`, `TestStoreMutationsRollbackOnPersistenceFailure`, `TestOffPersistenceFailureKeepsConsistentState`, `TestWriteFileAtomicDirSyncFailure`, `TestStoreDirSyncFailureCommitsVisibleState` |
| XSS/untrusted output/static CSP/PWA assets | `TestUntrustedTerminalOutput`, `TestStaticAssetsAndHeaders`; optional dev-only `make browser-test` CDP harness (`tools/ansi_browser_test.py`, not in `make check`) exercising the production parser and an isolated daemon+keepers end to end |
| SSE updates/dedupe/unavailable/client limit/revocation/expiry | `TestSSEUpdatesDedupeAndUnavailable`, `TestSSERevocationTerminatesStreamAndInput`, `TestSSENoSensitiveSnapshotAfterRevoke`, `TestSSEDeviceExpiryClosesStream`, `TestSSEClientLimit`, `TestRevokeDoesNotWaitForQueuedInputs`, `TestOffClearsPendingEnrollmentsAtomically`, `TestPairReplaceClearsPriorPendingEnrollments`, browser harness revocation copy/list/draft clearing checks, hub tests |
| Limits, slow/connection caps, rate/dedupe/revocation primitives | `TestResourceLimitsAndTruncation`, `TestLimitListener`, `TestRateLimiter`, `TestRequestDeduper`, `TestRevocationHub`, `TestKeyedMutexSerializesAndCleans` |
| Device proof of possession, challenge replay/expiry/boot binding, stolen-cookie rejection, require_pop fail-closed enrollment, Mac identity pinning | `TestPoPEnrollmentBindsKeyAndSignsResponse`, `TestPoPRequiredWhenDeviceKeyBound` (replay, wrong key), `TestPoPTamperRejected` (body/method/path/query tamper), `TestPoPChallengeRateLimitIsPerDevice`, `TestPoPChallengeExemptFromGlobalAPILimiter`, `TestPoPRequireModeRejectsPubkeylessDevices`, `TestPoPChallengeStoreSemantics`, `TestDoctorPoPMatrix`, `TestOpaqueRelaySeesOnlyCiphertext` (recording/tampering TCP relay), browser harness `run_pop_e2e` in `tools/ansi_browser_test.py` |
| Single-owner cap (`max_devices`), Mac-authorized replacement pairing | `TestStoreMaxDevices`, `TestValidateConfigMaxDevices`, `TestDaemonPairMaxDevicesReplace` |
| Exposure TTL (expiry, stale-timer generation guard, wall-clock sleep backstop), shared dual-stack gate, separate public/loopback budgets, `rc off` disables exposure | `TestDaemonExposeTTL`, `TestCmdExposeTTLParsing`, `TestGatedListenerWallDeadline`, `TestGatedListenersSharedGate`, `TestDaemonDirectListenExposeGate`, `TestValidateConfigDirectListen`, `TestAdminOffDisablesDirectExposure`, `TestTLSListenFloodDoesNotStarveLoopbackHTTP` |
| PCP client (fake-gateway exchange, assigned-address sanity, epoch divergence, nonce persistence, manager lifecycle/delete, unsupported-version handling, wire encoding, rapid-restart/delete ordering, zero-lifetime renewal, wrong-nonce error binding, renewal stops on disable) | `TestPCPExchangeFakeServer`, `TestPCPValidateAssigned`, `TestPCPEpochInvalid`, `TestPCPNoncesPersist`, `TestPCPManagerLifecycle`, `TestPCPManagerUnsupportedVersion`, `TestPCPSpecsFromConfig`, `TestPCPBuildMapRequestSuggestedIP`, `TestPCPManagerRapidRestartKeepsMapping`, `TestPCPManagerRenewalLifetimeZeroRecreates`, `TestPCPExchangeRejectsWrongNonceError`, `TestPCPManagerRenewalStopsWhenDisabled`, `FuzzParsePCPResponse` |
| TLS hot reload (renewal pickup, corrupt replacement keeps previous, expired fails closed, loosened key perms detected), local CA (chain verify, name constraints, key perms, hostname required by default) | `TestCertReloaderReloadsAndFailsClosed`, `TestCertReloaderDetectsLoosenedKeyPermissions`, `TestLoadTLSValidation`, `TestLocalCAInitIssueVerify`, `TestLocalCANameConstraints`, `TestLocalCAKeyAndInitGuards`, `TestCmdCARequiresHostnameConstraintByDefault` |
| Relay target restriction (single-lookup IP pinning, strict boolean override), per-IP pending+active caps, bounded relay lines | `TestValidateRelayTarget`, `TestPinRelayTargetSingleLookupEnforcesLoopback`, `TestRelayConnectAllowFlagStrictBoolean`, `TestRelayPendingPerIPCap`, `TestRelayPromotionPerIPCap`, `TestReadRelayLineBounded`, `FuzzReadRelayLine` |
| DNS evidence classes (match/mismatch/absent/error, no reachability claims) | `TestDNSReachability` |
| Direct listener validation + exposure gate (default off, admin toggle) | `TestValidateConfigDirectListen`, `TestDaemonDirectListenExposeGate` |
| DDNS provider updates (auth headers, proxied=false, preserve-A, webhook) + change-only loop | `TestCloudflareProviderUpdate`, `TestDesecProviderUpdate`, `TestDuckDNSProviderPreservesA`, `TestWebhookProviderUpdate`, `TestDDNSLoopUpdatesOnlyOnChange`, `TestValidateConfigDDNS` |
| Opaque relay signal-and-dial (e2e TLS through relay, fingerprint pin, wrong-token rejection) | `TestOpaqueRelaySignalDial` |
| TLS cert/key/host coverage/key perms, TLS1.3 minimum, verification failures, Secure cookie/HSTS, plain-HTTP public Host rejection | `TestLoadTLSValidation`, `TestDaemonTLSEnrollmentAndVerification`, `TestDaemonTLSRepeatedShutdown`, `TestPublicHostNotAcceptedOnPlainHTTP` |
| Install/lifecycle/plist/doctor/perms/purge-safety | `TestRenderPlistAndPathEnv`, `TestLaunchdInstallLifecycleFake`, `TestLaunchdConfigPermissions`, `TestLaunchdBootoutFailureFailsClosed`, `TestLaunchdPrintErrorFailsClosed`, `TestSafeRemoveDataDirRefusesUnsafePaths`, `TestUninstallPurgePreflightPreservesInstall`, `TestUninstallPurgePreservesFilesWhileDaemonLockHeld`, `TestWaitForDaemonGoneStaleSocket`, `TestWaitHelpersBoundedWithHangingSocket`, `TestDocsDoNotClaimRemovedSSHIntegration`, `TestDoctorBaselineAndProblems`, `TestDoctorTLSValidation`, `TestPrivateDirAndAtomicFile`, `TestStoreStateValidationAndPermissions` |
| Run env/cwd/args/helper/reuse/PID ancestry/nested attach | `TestStartOrReuseSessionPreservesEnvCwdArgs`, `TestExecHelper`, `TestEncodeDecodeEnv`, `TestResolveSessionNameAndPID`, `TestTmuxRunHelpersAndCleanup`, `TestAttachArgsNestedTmux`, `TestAttachSessionExecutesSwitchClientInTmux`, `TestCreateSessionWithEnvCleansCreatedSessionOnMetadataFailure` |
| Fuzz targets | `FuzzValidatePasteText`, `FuzzSessionID`, `FuzzValidKey`, `FuzzParsePublicURL`, `FuzzDecodeEnv` (bounded runs documented in STATE) |
| Repository/history hygiene | Pre-commit scan for personal emails/domains/tunnel UUIDs/credentials/absolute home paths; Git history rewritten locally to generic author identity before any push; docs use `rc.example.com`/`YOUR_*` placeholders only |

## Known limitations, remaining risks and unresolved questions

- An IPv4-only client network cannot reach an IPv6-only Mac directly
  (NAT64/DNS64/464XLAT translate only outbound from the IPv6 side); that
  combination requires the forwarded-IPv4, SSH-relay, or `rc relay`
  deployments. `rc` creates no PCP/UPnP/NAT-PMP router mappings.
- Direct IPv6 reachability usually requires relaxing the router's IPv6
  firewall, which on some CPEs is a
  single LAN-wide toggle rather than a per-host pinhole — understand and
  scope that exposure before enabling it; the rc exposure gate default-off
  protects the Mac side but cannot scope the router side.
- WebAuthn user-presence/verification lock (Face ID at unlock/foreground
  return) is designed in PLAN.md but **not implemented**; current
  protection is device PoP + short-lived challenges + revocation.
- Independent adversarial reviews (multiple cycles, including a final dual
  review at feature freeze with isolated canary/privacy probes) and manual
  Mac + Cloudflare Tunnel + iPhone acceptance are complete; publication is
  pending the maintainer's explicit approval and has not happened yet.
- Revocation/expiry linearization: queued SSE snapshots are dropped after
  revocation/expiry checks, but an SSE write already in progress can complete
  after the administrative revoke call returns (at most one pre-revocation
  snapshot; documented exception). Strict no-bytes-after-return would require
  canceling in-flight writes; not claimed.
- Relay confidentiality is P0. Device-bound proof of possession and
  pair-time Mac identity pinning are implemented on the
  `impl/relay-confidentiality` branch (point 10), so a stolen cookie alone
  no longer authorizes access. However, in Cloudflare
  Tunnel mode the terminating edge still sees plaintext terminal traffic
  and delivers the JS client, so that mode remains **not approved for
  confidential sessions**; genuine end-to-end confidentiality requires the
  opaque-TLS transports (OpenSSH reverse forwarding to the Mac TLS
  listener, or WireGuard), where TLS terminates only on the Mac. The
  browser cannot pin the Mac identity on later visits (no standard API),
  so after enrollment ongoing server authentication rests on TLS server
  authentication for the public hostname — still vastly stronger than a
  terminating relay, and pair-time substitution is detectable. iOS
  WebCrypto/IndexedDB persistence behavior (script-storage eviction in
  Safari tabs vs Home Screen apps vs Brave) requires real-device
  validation; a lost device key means revoke + re-pair by design.
- No WebAuthn/passkeys: cookie persistence depends on Safari/iPhone; users should
  rely on device passcode/biometric lock; passkey integration is future work.
- No SSH tunnel supervisor: external OpenSSH services are user-managed and
  rc status/doctor do not monitor them. The managed Cloudflare Tunnel
  (tunnel_mode=managed) IS supervised and its state is reported by
  rc status/doctor. External OpenSSH usage is documented with strict
  host-key checks and TLS on loopback.
- Local loopback HTTP cookie is not `Secure` (plain HTTP localhost); remote HTTPS
  cookies are `Secure`. Never tunnel/forward the HTTP listener or bind non-loopback.
- Global rate limits (enroll/auth-fail/API) can cause temporary denial for
  legitimate users under abuse; no per-IP due loopback tunnel source; could evolve
  to per-device/per-token limits.
- Same-user processes are trusted; local admin socket/filesystem boundary does not
  defend against same-user malware/root. Session allowlisting is not an OS sandbox.
  In particular, a same-user process that unlinks `daemon.lock` while a daemon is
  alive can make lifecycle wait helpers treat it as gone; such a process can
  already kill the daemon or read its 0600 state, so this adds no boundary.
- Relay/SSH host is trusted for availability; it can observe connection metadata
  and block traffic, though not decrypt TLS. Certificate/DNS/relay operations are
  external user responsibilities; expired certs fail closed (doctor helps).
- Cloudflare Tunnel mode trusts Cloudflare at the edge (browser TLS terminates
  there, so Cloudflare can observe HTTP/metadata and affects availability);
  Cloudflare account/domain/tunnel/credentials/Access/service are external and
  user-managed; `rc install`/`uninstall` do not manage `cloudflared`, DNS or
  Cloudflare resources; `cloudflared` and Cloudflare terms are outside rc's trust
  and supply-chain boundary. Use external OpenSSH+TLS where edge plaintext
  visibility is unacceptable. Mac-terminated HTTPS (validated cert/key) is
  the only supported origin for public hosts; the plain HTTP listener is
  bound only in local-only mode, and there is no proxy mode.
- A keeper killed mid-paste loses that input (fail-safe direction); the
  one-shot launch file (0600, deleted at keeper startup) never persists
  environment beyond startup.
- Failed persistence makes revocation/share/off mutations fail with an error and
  leave in-memory/on-disk/stream state unchanged (transactional rollback); the
  operator must retry. Revocation is not claimed under an unwritable state dir.
- A daemon shutdown context deadline can force-close HTTP/SSE connections after a
  short grace drain; in-flight HTTP requests may be interrupted. Tmux sessions
  are never affected.
- Remote snapshots come from a documented VT subset (no rewrap on resize,
  no graphics); local attachment is raw passthrough and unaffected.
- Machine reboot terminates all sessions (no process survives a reboot); launchd restarts
  daemon and persists devices/shares/config, but sessions must be restarted.
- macOS launchd installation only; Linux daemon/CLI is best effort without a
  systemd installer. `govulncheck` was not available in the environment and was not
  installed (requires approval); run it in CI/review if available.
- The one-shot launch file for `rc run` briefly stores the child environment
  (including any secrets in env) at 0600 in the 0700 session dir; the keeper
  reads and deletes it at startup; same-user boundary.
- UI clipboard behavior depends on iOS Safari permissions; no offline service
  worker by design (avoids caching sensitive data); PWA installability follows
  Safari Home Screen support.
