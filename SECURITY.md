# rc — Security Model and Threat Assessment (Release Candidate)

## Status

This is a pre-release candidate published at
https://github.com/rc-term/rc. It implements device authentication,
explicit pairing/revocation, loopback-only daemon listeners and one
remote path: an rc-managed or owner-run Cloudflare Tunnel carrying
end-to-end encrypted traffic to the loopback E2EE listener. Earlier
direct/TLS, SSH-relay, self-hosted relay, DDNS and PCP mechanisms were
removed. Multiple independent whole-system audits and delta reviews
have been run against it; physical iPhone acceptance is performed by
the maintainer on their own device before any stable release.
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
  and cloudflared binary; local browser on the Mac; the
  phone's OS/browser and passcode/biometric lock; the user's tunnel host
  and the GitHub Pages verifier origin **for availability** (the tunnel
  carries E2EE ciphertext only; the verifier origin is additionally
  trusted to deliver an honest bootstrap — see the trust assumption in
  the E2EE section).
- **Untrusted**: terminal output/pane content/session names (rendered as text only);
  HTTP request input, cookies/headers from unauthenticated clients; foreign browser
  origins; LAN/Internet clients; relay network observers; enrolled devices with
  expired/revoked credentials; third-party websites attempting DNS rebinding/CSRF.
- **Out of scope / not defended**: compromised Mac or iPhone, malicious browser
  extensions, root/kernel attackers, same-user malware already able to read memory/
  files/keeper sockets, cloudflared/Go/browser vulnerabilities (patched system
  packages/toolchain assumed), physical device access without OS lock.

## Threat model and controls

| Threat | Actor / vector | Controls in RC | Residual / notes |
| --- | --- | --- | --- |
| Unauthenticated remote/local API access | Local process / LAN / Internet | Auth required for the app shell, all frontend assets and every web/API route; the only exception is the capability-gated enrollment surface; every other unauthenticated route returns one identical generic 404 (no redirect, no identifying metadata); `/api/` keeps generic 401 JSON; no listeners on non-loopback; tests disclosure matrix over all routes | Discoverability reduction is not authentication: security rests on the enrollment secret/capability, device cookie, expiry and revocation; any local same-user process can read cookie? Cookie is in browser only; state has only token hash; same-user can use admin socket/files by design |
| Enrollment theft/replay | Network observer / local user / browser history | Two independent 256-bit `crypto/rand` values: a path capability (server-verifiable gate for the enrollment page/assets, never consumed by GET/HEAD/prefetch) and a fragment secret (never sent in a URL); 5-minute TTL; atomic single-use under mutex; pair page scrubs capability+fragment from address bar/history immediately; enrollment rate limit 10/min; max 8 pending; only hashes stored (no capability/secret persisted); invalid/expired/fabricated/consumed/mismatched all return the identical generic 404; tests replay/expiry/race | Terminal output of `rc pair` includes the link by necessity; protect terminal/log screenshots; capability is visible in same-machine proxy/tunnel request-path logs (single-use, 5-minute, useless after enrollment/expiry); the fragment secret is sent once in the enrollment POST body over the configured TLS transport, so the TLS-terminating edge (or the same-machine loopback hop in certificate-free proxy mode) sees that one body — rc never logs it and it never appears in a URL, but external proxy/edge body logging is outside rc's control and the terminating edge is trusted for that single request; the fragment additionally carries the Mac Ed25519 identity public key and the pair page verifies the server's enrollment signature, so endpoint substitution at pairing time is detected (fingerprint also printed by `rc pair`) |
| Enrollment brute force | Remote client / local process | 256-bit capability and secret + 5m TTL + 10/min global rate + 429; failed JSON/mutation headers folded into the same generic 404 before consume | Global limit can temporarily deny legitimate pairing during abuse (availability tradeoff); no per-IP due loopback tunnel source |
| Device credential theft | Filesystem reader / log reader / XSS | Only SHA-256(token) in state.json 0600 in 0700 dir; raw token only in `HttpOnly; SameSite=Strict` cookie (Secure on TLS); no JS/localStorage/sessionStorage/service worker; no token in URLs/logs; strict CSP/no innerHTML; tests raw-token-not-in-state and log-secret scan | Same-user filesystem/browser compromise can read cookie/process memory; TLS terminates on Mac so relay cannot read cookie |
| CSRF / cross-origin / DNS rebinding | Malicious website / malicious page / rebinding DNS | Host allowlist (loopback + configured public hosts, exact); Origin header required and exact on mutations; missing/mismatched Origin rejected; `X-RC-CSRF: 1` custom header forces CORS preflight; JSON Content-Type required; no CORS headers/OPTIONS; SameSite=Strict; tests Host/Origin/CSRF/CORS | P0-style local HTTP has no TLS; browser cross-origin protections still apply; local same-user curl can call API with stolen cookie only |
| Session data leak / unauthorized session | Enrolled device asking for another session | Explicit share list; each share pinned to keeper PID + start token + session ID + creation time + name; revalidated from live metadata every request/poll and immediately before input; list filters; missing/unshared/renamed/recreated return 404; tests isolation+rename+reuse | Authorized device can read/control all explicitly shared sessions; share management is local CLI only, except sessions created from the web dashboard (authenticated + PoP, refused in read-only windows, rate-limited, argv-only no shell), which are shared by exact identity at creation |
| Session/pane identity reuse | Session recreated/renamed or keeper restarted (PID reuse) | Identity includes keeper PID + process-start token, session ID, session_created and name; recreated same-name session not auto-shared (shares cleared by a revoking off restore on next enable only for the exact identities recorded at off time — never for explicitly unshared/never-shared sessions); re-share explicitly otherwise; stale metadata detected via token mismatch and never acted on | A recreated session reusing name+creation second is still distinguished by keeper PID/token; same-session identity assumed trusted |
| Command/argument injection | Session names, paste text, keys, PID, config paths, launch env hand-off | All subprocesses argv-only (`exec.CommandContext`); `rc run` execs the user command directly with its original argv (no shell wrapper, no interpolation); session IDs validated (`24-hex`, legacy `$N` accepted only for state loading); names compared in Go never interpolated; paste/key input travels as framed IPC payloads; key whitelist; PID parsed integer and matched only against rc-managed sessions; keeper launch env travels in a one-shot 0600 file deleted at startup; tests malicious session name/paste/PID | Config paths trusted user files; `rc run` user command/args intentional; same-user processes are within the trust boundary |
| Terminal escape/control injection | Pasted text / terminal output | Keeper VT emulator consumes OSC/DCS/APC (clipboard/hyperlink payloads dropped, never proxied); snapshots carry SGR CSI only; the local replay ring additionally strips terminal queries and side-effecting sequences (OSC 52/8 setters, DCS/APC/PM/SOS strings) so reattach never re-executes output produced while detached (live fanout to the owner's own terminal is raw by design); CR and NUL rejected server-side; multiline requires target bracketed paste; bracketed-paste markers in pasted text refused at server, backend and keeper (defense in depth); paste arrives as one atomic IPC unit, never appended Enter; tests ESC/CR/NUL/control bytes and bracketed markers | Target app receiving bracketed paste content is trusted to handle it; local terminal user can still type control chars directly |
| Stored/reflected XSS in UI | Terminal output, session/device names, API errors | JSON encoding; all untrusted DOM writes via `textContent`/text nodes; ANSI SGR styling rendered only as validated `element.style` values on created spans (OSC/hyperlinks/clipboard ops dropped, malformed sequences ignored, segment-count fallback to plain text); no `innerHTML`/`eval`/`Function`/`document.write`; strict CSP `default-src 'self'`, `script-src 'self'`, no inline; `nosniff`; pair page/PWA static checks; tests untrusted `<script>`/img output and hostile ANSI fixtures | Browser/CSP engine trusted; no third-party scripts; no service worker cache |
| Device revocation lag / stale streams | Revoked/expired device | Store mutations are transactional (copy + save + commit, rollback on persistence failure; single-save `Off`); inputs queue outside `authGate` (deduper → input lock → gate order) so revoke never waits behind queued input — queued requests re-authenticate under the gate and are rejected before executing, while an input already executing in the keeper may complete (≤ its bounded write); revoke then removes the device and closes streams; SSE loop prioritizes revoked/expiry/done checks and re-authenticates before consuming/writing an event; expiry timer closes SSE at ExpiresAt; failed persistence returns an error with no partial state change (operator retries; device/stream remain consistent); tests rollback, revoke during SSE/input, expiry, post-revoke/off stream behavior | Already-executed input before revoke call cannot be un-sent; persistence failure means revocation did **not** happen and CLI reports failure; in-flight SSE write may complete concurrently; operator must retry |
| Input replay / duplicate execution | Reconnect, retry, browser/network ambiguity | No persisted queues or automatic replay; UI never auto-retries; composer preserved; explicit feedback distinguishes rejected vs uncertain; optional `X-RC-Request-Id` bounded TTL deduper waits on concurrent duplicate and records only success; per-session input mutex; tests duplicate concurrent same-id executes once | If client loses response after execution and manually retries with a new id, text can duplicate; UI warns to check terminal; local input is not atomic with remote input |
| Daemon crash/restart/shutdown harms sessions | Daemon lifecycle | Daemon owns no PTYs or children; it only proxies IPC to keepers; bounded Stop cancels HTTP/hub, force-closes listeners/connections after a short grace, removes socket and releases flock; managed-mode cloudflared is supervised only when tunnel_mode=managed (external transports remain unsupervised); tests shutdown/restart/stalled poll preserve sessions and complete within context | Mac reboot does NOT preserve sessions; killing a keeper kills its child (documented, accepted failure domain) |
| Remote transport plaintext/tampering | Network attacker / malicious relay / Cloudflare edge | The daemon binds loopback only: a plain HTTP listener (local-only mode) and the E2EE ciphertext listener (`e2ee_listen`) behind the owner's tunnel. There is no TLS/direct/relay listener in the current design; remote access exists only through the E2EE channel (Noise NN handshake + AES-GCM, device-bound PoP, pinned Mac identity), so a terminating tunnel edge sees ciphertext only and cannot deliver the client (the signed bundle is verified before execution). `rc off` closes the gated listener; the managed cloudflared child is stopped by rc, an external tunnel is owner-managed and reaches a closed socket while off. Remote listeners require `require_pop=true` and `max_devices=1`; there is no reverse-proxy trust in `X-Forwarded-*`/`Cf-*` headers. | Tunnel/edge controls availability and traffic metadata only; guided setup (`rc setup --create-tunnel`, explicit opt-in) creates the managed named tunnel, routes DNS and writes `cloudflared.yml` via the official cloudflared CLI — credentials stay in the per-user `~/.cloudflared` directory (cloudflared's own location, outside RC_HOME) and the rc data dir (0600), never in this repo or logs; account login/DNS ownership remain the operator's proof, not bypassable by rc; local HTTP loopback must never be forwarded directly (it is not bound when E2EE is configured) |
| Resource exhaustion / DoS | Many clients, huge bodies/pane output, slow clients, brute force | Loopback bind; shared TCP connection semaphore (`max_connections`, rejects excess close); SSE max clients 503; body max 64 KiB (paste text 48 KiB); capture max lines 10000 (configurable 1–10000) + tail 256 KiB default (configurable to 1 MiB); keeper snapshot frame-fit clamp 1 MiB; HTTP header/read/idle timeouts; SSE write deadline 10s; bounded hub channels (latest-wins); rate limits (enroll 10/min, auth failures 30/min, API 600/min global); bounded state/rate maps/dedupe; tests caps/limits/truncation/concurrency/rate limiters | Global rate limits can affect legitimate clients under abuse; attacker with valid device can consume bounded resources; no per-device quotas beyond global connection/SSE caps |
| Credential/session/log leakage | Files, logs, browser storage, crash artifacts | State/config/socket/env files 0600 in 0700 dir; fail closed on looser permissions; raw tokens never logged/stored; `rc pair` code not logged by daemon; log secret scan test; debug logging redacts env/user args; no telemetry/external assets; no service worker | `rc pair` displays link on terminal by design; daemon.log available to same user; crash dump/core memory out of scope |
| Lifecycle/install abuse | Local user / installer | Install no sudo/root; only `~/.local/bin/rc`, `~/Library/LaunchAgents/dev.rc.daemon.plist`, `~/.rc`; atomic binary copy; launchd runs user label with Umask 077; uninstall default preserves state; `--purge` preflights canonical path and refuses `/`, system roots, home/cwd ancestors, symlinks, unapproved names, and partial removal before validation; fake launchctl tests | User launching `rc install` trusts repo/binary and current PATH/Go toolchain; relay/DNS/cert setup external |
| Supply chain/dependencies | Third-party code | Two direct vendored Go modules (`github.com/coder/websocket`, `github.com/flynn/noise`) plus indirect `golang.org/x/crypto`/`golang.org/x/sys`, exact versions pinned by `make deps-check` and scanned by `govulncheck` in CI; zero npm/frontend packages; assets embedded; no CDN | Go stdlib/toolchain, cloudflared, macOS are system trust |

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
5. **Off, suspension and revocation**: bare `rc off` (and dashboard `O`)
   SUSPENDS — the same code path as TTL expiry: the exposure gate and
   managed tunnel close immediately (live connections drop), pending
   enrollments are cancelled, but the paired device, shares and the
   read-only policy are retained, so the next `rc on` reconnects the
   previously trusted device via a fresh authenticated handshake with
   no re-pairing. Permanent revocation is explicit: `rc revoke ID`,
   dashboard `R`, or `rc off --revoke` acquire `authGate.Lock` (wait for
   in-flight mutations), update persisted state, and close matching
   stream channels (`revocationHub.revokeDevice/revokeAll`); active
   handlers return immediately and the token no longer authenticates,
   including while exposure is suspended. `rc off --revoke` also clears
   shares and pending enrollments; managed sessions remain running
   locally, recording the exact share identities it cleared. Enabling
   exposure (`rc on`, dashboard `O`) restores precisely those recorded
   identities that still match a live keeper (same exact-identity path as
   `rc share`), so revoke-off → on → pair restores session visibility
   without touching keeper processes. Sessions explicitly unshared
   (`rc unshare`, including while off) or never shared are never
   restored, and a recreated same-name session has a different identity
   and is not restored either. Nothing is reachable while exposure is
   off, single-device and credential-expiry enforcement are unchanged,
   and access still requires an enrolled device. Exposure never
   survives daemon restart or reboot.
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
   detectable. PoP proves key possession; payload confidentiality
   against the tunnel edge is provided by the E2EE channel below.

## Remote transport security model

`rc` is fully functional without any tunnel. Remote exposure is off by
default and enabled explicitly (`rc on`, finite TTL). Two tunnel
ownership modes exist: **managed** (rc owns one `cloudflared` child
process) and **external** (owner-run tunnel pointing at
`e2ee_listen`). Documentation uses generic placeholders (`rc.example.com`,
`YOUR_DOMAIN`, `YOUR_TUNNEL_NAME`, `YOUR_TUNNEL_UUID`); no
personal domains, emails, tunnel UUIDs, credentials, absolute home paths or
machine-specific infrastructure belong in source, tests, docs, examples or Git
history. Machine-specific configuration and credentials live outside the repo.

- **External Cloudflare Tunnel (owner-run)**: the user creates and
  owns account/domain/tunnel/credentials/DNS/ingress. Ingress must
  target the loopback E2EE listener (`http://127.0.0.1:<e2ee_listen
  port>`); rc validates the managed-mode ingress file to exactly that
  target plus a 404 catch-all and refuses broader configs. Only E2EE
  ciphertext and the public signed bundle cross the tunnel.
  **Trust boundary:** Cloudflare is trusted for availability and
  connection metadata only — it cannot read terminal traffic, inject
  frames, or deliver the client (see the managed bullet below; the
  same E2EE channel protects external mode). Cloudflare Access is
  optional defense-in-depth and never replaces rc device auth. `rc`
  ignores `Cf-*` and forwarded headers; no header-trust path exists.
  The earlier plain-TLS tunnel mode (edge-terminated plaintext) was
  removed: it trusted the edge with terminal contents and client
  integrity, which the E2EE design eliminates.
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
- **Transport model: loopback + E2EE only.** The daemon binds only
  loopback listeners: plain HTTP in local-only mode (never bound when
  E2EE is configured) and the `e2ee_listen` ciphertext listener that the
  owner's tunnel (managed cloudflared or an external tunnel) forwards
  to. There is no TLS-terminating, direct, or relay listener, and no
  reverse-proxy mode: configs still carrying `"reverse_proxy": true`
  fail closed at load (strict unknown-field decoding; `rc doctor` names
  the fix). Confidentiality against the terminating tunnel edge rests
  on the application's E2EE channel, not on transport TLS; the edge
  cannot deliver the client because the independently hosted verifier
  executes only the Mac-signed, hash-verified bundle.
- **Finite, unified exposure (consolidation).** One gate governs the
  E2EE listener: default-off at every daemon start,
  finite TTL by construction (default 24h, max 24h, no indefinite path),
  generation-guarded expiry plus a wall-clock watchdog for sleep. While
  off, the underlying listening sockets are closed (not merely refusing
  accepts) and outstanding PoP challenges are invalidated; queued writes
  re-check authorization under the auth gate and observe
  revocation/expiry/read-only transitions before executing.
  `--read-only` windows refuse paste/keys server-side (reads/streams
  unaffected; streams also stop at the wall deadline within one keepalive
  interval). The managed cloudflared child is stopped by `rc off` and on
  TTL expiry; an external owner-run tunnel is not supervised, but while
  exposure is off its traffic reaches a closed gated socket and
  authenticates nothing.
- **Single-owner state reconciliation.** With a remote listener configured,
  daemon startup clamps legacy device expiries to 30 days and revokes all
  but the newest active device when more than `max_devices` are active, so
  upgraded installs cannot silently keep the excess devices or
  decade-long expiries that pre-consolidation defaults allowed. Protocol
  versioning is single-version and fail-closed (`rc-pop-v1` plus persisted
  per-device `proto_version`/`key_alg`; mismatch requires re-pairing; no
  negotiation, no config knob). Device activity is recorded only after
  successful PoP verification, never via the cookie-only challenge
  bootstrap.
- **Local transport**: the loopback HTTP listener accepts loopback Host names
  only and is bound only in local-only mode; its cookie is not `Secure` over
  plain HTTP and it must never be forwarded through a tunnel directly (it is
  not bound at all when `e2ee_listen` is configured). rc refuses non-loopback
  binds for every listener (verified after bind); non-loopback
  `public_url`/public hosts require `e2ee_listen`. The earlier direct/TLS,
  self-hosted relay, DDNS and PCP/UPnP mechanisms were removed: they added
  reachability paths (router state, DNS credentials, extra listeners)
  without improving on tunnel + E2EE for the single-owner use case.

## Security invariants

1. Fail closed on missing/invalid/expired/revoked auth, invalid Host/Origin/CSRF/
   content-type, invalid IDs/keys/config/state, loose file/key permissions,
   trailing config/state data, or unknown session/share identity; missing and
   forbidden sessions both return 404.
2. Every network listener binds literal loopback (`127.0.0.1`/`::1`), verified
   after bind. The E2EE ciphertext listener starts **disabled** on every daemon
   start and serves nothing until `rc on`; `rc off`/TTL expiry also closes live
   connections and stops the managed tunnel. Plain HTTP (local-only mode)
   accepts loopback Host names only; local admin only on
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
11. No custom cryptographic protocol: Ed25519 (pair-time Mac identity) and
    ECDSA P-256 (device proof of possession) from stdlib/WebCrypto with
    server-issued single-use challenges. Remote sessions additionally encrypt
    payloads end-to-end (Noise NN handshake + AES-GCM over the
    `e2ee_listen` loopback listener, independently hosted verifier) so the
    tunnel/edge carries ciphertext only; the local plain-HTTP mode is
    loopback-only by construction.
12. Bounded shutdown/restart (short graceful drain + forced close; hub context)
    does not touch keeper sessions; machine reboot limits documented honestly.
13. rc creates no router mappings (no PCP/UPnP/NAT-PMP) and publishes no
    DNS records: reachability is delegated entirely to the owner's
    Cloudflare Tunnel, and the earlier direct-listener/DDNS/relay
    experiments were removed rather than kept as parallel options.
14. Exposure TTL is server-enforced with a generation-guarded monotonic
    timer plus a wall-clock watchdog (macOS sleep freezes monotonic
    timers); expiry runs the full teardown atomically (gate, live
    connections, managed tunnel). The gate starts disabled at every
    daemon start and after reboot, with or without a TTL. Public and
    loopback connection budgets are separate semaphores so public floods
    cannot starve local access. `rc off` disables exposure immediately
    along with devices and shares. The managed tunnel ingress is
    validated to target only the loopback E2EE listener (plus a 404
    catch-all), so a misconfigured tunnel cannot expose other local
    services through rc.

## Security test matrix (automated)

| Area / threat | Tests |
| --- | --- |
| Auth bypass, cookies, enrollment replay/expiry/rates, device expiry/revocation, logs | `TestAuthEnrollmentAndSessions`, `TestAuthFailureRateLimit`, `TestEnrollmentRateLimit`, `TestBogusEnrollmentsDoNotConsumeRateBucket`, `TestPairQRCode`, `TestLifecycleCommandsRejectExtraArgs`, `TestLogsContainNoSecrets`, `TestStoreEnrollmentDeviceLifecycle`, `TestStoreEnrollmentLimitsAndNames`, `TestRevokePersistenceFailureIsTransactional`, `TestConsumeEnrollmentRollbackOnPersistenceFailure`, `TestLastSeenRecordedOnlyAfterPoP`, `TestTouchDeviceLastSeenOnlyAfterExplicitTouch` |
| Authenticated-only surface, capability gating, disclosure indistinguishability, concurrent consumption | `TestUnauthenticatedDisclosureMatrix`, `TestEnrollmentConcurrentConsumption`, `TestStaticAssetsAndHeaders`, `TestCaptureIncludesANSIStyling`, `TestUntrustedTerminalOutput` |
| CSRF/Origin/Host/CORS/API validation | `TestHostOriginCSRFAndValidation`, `TestStaticAssetsAndHeaders`, `TestHostOriginHelpers` |
| Session auth/isolation/identity pin/rename/reuse | `TestSessionsIsolationRenameAndReuse`, `TestStoreShareIdentityPin`, `TestMaliciousSessionNameIsData` |
| CLI/admin/local socket perms, attach PID, restart persistence, off, exact identity, bounded shutdown | `TestDaemonAdminLifecycle`, `TestAdminAttachPIDAndErrors`, `TestAdminExactShareIdentity`, `TestAdminSocketClientSafetyAndStale`, `TestDaemonRestartPreservesDevicesSharesAndSessions`, `TestDaemonAttachAndUnshareCommands`, `TestCLICommandsWithoutDaemon`, `TestDaemonStopBoundedWithStalledPoll`, `TestShutdownPreservesSessions`, `TestDaemonStartReleasesLockOnUnixListenFailure`, `TestWaitForDaemonGoneStaleSocket` |
| Terminal safety, injection, paste/control/bracket/keys, dedupe/concurrency, transactional state | `TestKeeperBackendPasteMarkerRefused`, `TestKeeperPasteMarkerRefused`, `TestKeeperBackendBracketedPasteWrap`, `TestPasteAndKeysAPI`, `TestInputDedupeAndSerialization`, `TestConcurrentRequestsAndBuffers`, `TestKeeperRingCircular`, `TestCaptureIncludesANSIStyling`, `TestLogsContainNoSecrets`, `TestStoreMutationsRollbackOnPersistenceFailure`, `TestOffPersistenceFailureKeepsConsistentState`, `TestWriteFileAtomicDirSyncFailure`, `TestStoreDirSyncFailureCommitsVisibleState` |
| XSS/untrusted output/static CSP/PWA assets | `TestUntrustedTerminalOutput`, `TestStaticAssetsAndHeaders`; optional dev-only `make browser-test` CDP harness (`tools/ansi_browser_test.py`, not in `make check`) exercising the production parser and an isolated daemon+keepers end to end |
| SSE updates/dedupe/unavailable/client limit/revocation/expiry | `TestSSEUpdatesDedupeAndUnavailable`, `TestSSERevocationTerminatesStreamAndInput`, `TestSSENoSensitiveSnapshotAfterRevoke`, `TestSSEDeviceExpiryClosesStream`, `TestSSEClientLimit`, `TestRevokeDoesNotWaitForQueuedInputs`, `TestOffClearsPendingEnrollmentsAtomically`, `TestPairReplaceClearsPriorPendingEnrollments`, browser harness revocation copy/list/draft clearing checks, hub tests |
| Limits, slow/connection caps, rate/dedupe/revocation primitives | `TestResourceLimitsAndTruncation`, `TestLimitListener`, `TestRateLimiter`, `TestRequestDeduper`, `TestRevocationHub`, `TestKeyedMutexSerializesAndCleans` |
| Device proof of possession, challenge replay/expiry/boot binding, stolen-cookie rejection, require_pop fail-closed enrollment, Mac identity pinning | `TestPoPEnrollmentBindsKeyAndSignsResponse`, `TestPoPRequiredWhenDeviceKeyBound` (replay, wrong key), `TestPoPTamperRejected` (body/method/path/query tamper), `TestPoPChallengeRateLimitIsPerDevice`, `TestPoPChallengeExemptFromGlobalAPILimiter`, `TestPoPRequireModeRejectsPubkeylessDevices`, `TestPoPChallengeStoreSemantics`, `TestDoctorPoPMatrix`, browser harness `run_pop_e2e` in `tools/ansi_browser_test.py` |
| Single-owner cap (`max_devices`), Mac-authorized replacement pairing | `TestStoreMaxDevices`, `TestValidateConfigMaxDevices`, `TestDaemonPairMaxDevicesReplace` |
| Exposure TTL (expiry, stale-timer generation guard, wall-clock sleep backstop), unified gate, separate public/loopback budgets, `rc off` disables exposure | `TestDaemonExposeTTL`, `TestCmdExposeTTLParsing`, `TestGatedListenerWallDeadline`, `TestGatedListenersSharedGate`, `TestAdminOffDisablesExposure`, `TestAdminOffDisablesExposureOnPersistFailure`, `TestPlainHTTPNotBoundWhenE2EEConfigured`, `TestWriteGateDeniesWhenDisabledOrReadOnly`, `TestExposureDoesNotSurviveRestart`, `TestSetExposureDefaultAndMaxTTL`, `TestSetExposureNegativeTTL`, `TestDisableIfGenGenerationGuard` |
| Plain-HTTP public Host rejection, loopback host policy | `TestPublicHostNotAcceptedOnPlainHTTP`, `TestPlainListenerHostPolicy`, `TestLoopbackHostnameNonCanonicalForms`, `TestHostOriginHelpers` |
| E2EE protocol (handshake auth, enrollment signature binding, bundle handlers, host pinning, JS/Go algorithm parity) | `TestE2EEHandshakeAuthFlow`, `TestE2EEAuthRejects`, `TestE2EEEnrollSigBinding`, `TestE2EEBundleHandlers`, `TestE2EEHostMatches`, `TestE2EEWSHandshakePendingReleaseAndReadOnly`, `TestPairJSAlgMatchesGo`, `TestPairURLPreservesSubpathSlash` |
| Managed tunnel lifecycle (on/off, TTL stop, unexpected exit, startup rollback, orphan cleanup, ingress validation, no unrelated-process signals) | `TestManagedTunnelLifecycleOnOff`, `TestManagedTunnelTTLStopsTunnel`, `TestManagedTunnelUnexpectedExitDisablesExposure`, `TestManagedTunnelUnexpectedExitAfterSecondOn`, `TestManagedTunnelStartupFailureRollsBack`, `TestTunnelOrphanCleanupOnDaemonStart`, `TestTunnelOrphanTokenMismatchNeverSignalled`, `TestTunnelStateClearRace`, `TestValidateTunnelIngressBypassesRejected`, `TestValidateTunnelConfigFile`, `TestSecondStartDoesNotKillLiveTunnel`, `TestConcurrentOffOnSerializesTunnel`, `TestStopTunnelGrandchildAndEscalation` |
| Native keeper acceptance: three keepers + daemon SIGKILL heartbeat continuity, client-kill survival, one-keeper isolation, slow-reader flood bound, resize ownership, upgrade rediscovery | `TestAcceptanceThreeKeepersServerKillAndRediscovery`, `TestAcceptanceClientKillAndTerminalClose`, `TestAcceptanceKillOneKeeperIsolatesOthers`, `TestAcceptanceSlowReaderFloodBounded`, `TestAcceptanceResizeOwnershipAndTerminalRestore`, `TestAcceptanceUpgradeBinaryRediscovery`, `TestDiscoverAndListDistinguishShared`, `TestDiscoveryRejectsStaleAndReused` |
| Keeper/VT terminal state (alt screen, queries answered once keeper-side, scrollback bounds, replay to late attach) | `TestVTPlainTextAndSGR`, `TestVTAltScreen`, `TestVTQueries`, `TestVTScrollbackAndTruncation`, `TestVTStaysBoundedOnFlood`, `TestVTSnapshotCostBounded`, `TestStripTerminalQueries`, `TestKeeperReplayToLateLocalAttach`, `TestKeeperSnapshotFrameFitsLimit` |
| Install/lifecycle/plist/doctor/perms/purge-safety | `TestRenderPlistAndPathEnv`, `TestLaunchdInstallLifecycleFake`, `TestLaunchdConfigPermissions`, `TestLaunchdBootoutFailureFailsClosed`, `TestLaunchdPrintErrorFailsClosed`, `TestSafeRemoveDataDirRefusesUnsafePaths`, `TestUninstallPurgePreflightPreservesInstall`, `TestUninstallPurgePreservesFilesWhileDaemonLockHeld`, `TestUninstallPurgeRefusedWithLiveKeeper`, `TestWaitForDaemonGoneStaleSocket`, `TestWaitHelpersBoundedWithHangingSocket`, `TestDocsDescribeManagedTunnel`, `TestDoctorBaselineAndProblems`, `TestPrivateDirAndAtomicFile`, `TestStoreStateValidationAndPermissions` |
| Keeper run/attach/resolve/identity (env filtering, PID selectors, session-name claims, discovery) | `TestKeeperLifecycleAndOwnership`, `TestOpenPTYChildControllingTerminal`, `TestResolveSelector`, `TestResolvePIDSelectorKinds`, `TestSessionNameClaim`, `TestSessionNameClaimConcurrentReclaim`, `TestKeeperBackendResolveAndShareIdentity`, `TestAttachInteractiveSelection`, `TestFilterKeeperEnvStripsRC`, `TestPidStartTokenBasics`, `TestPidStartTokenSelf` |
| Setup/config migration (legacy upgrade, E2EE mode switching clears stale tunnel fields, tunnel-mode validation) | `TestUpgradeLegacyInstallEndToEnd`, `TestLegacyConfigMigratesTransactionally`, `TestMigratedConfigWriteFailureRestoresOriginal`, `TestSetupModeSwitchClearsOtherMode`, `TestConfigureSetupE2EETunnelModeValidation`, `TestConfigureSetupSwitchAwayFromTunnelMode`, `TestSetupE2EEInvalidFlagsCreateNothing`, `TestValidateConfigRemoteInvariants` |
| Fuzz targets | `FuzzValidatePasteText`, `FuzzSessionID`, `FuzzValidKey`, `FuzzParsePublicURL`, `FuzzDecodeEnv`, `FuzzParseDevicePublicKey`, `FuzzVTWrite`, `FuzzReadFrame` (bounded runs documented in STATE) |
| Repository/history hygiene | Pre-commit scan for personal emails/domains/tunnel UUIDs/credentials/absolute home paths; Git history rewritten locally to generic author identity before any push; docs use `rc.example.com`/`YOUR_*` placeholders only |

## Known limitations, remaining risks and unresolved questions

- Remote reachability requires the owner's Cloudflare Tunnel: rc opens
  no router pinholes, creates no PCP/UPnP/NAT-PMP mappings and publishes
  no DNS records. The phone needs ordinary Internet access to the tunnel
  edge; the Mac needs outbound connectivity to Cloudflare. Local use
  (`rc run`/`rc attach`) needs neither.
- WebAuthn user-presence/verification lock (Face ID at unlock/foreground
  return) is designed in PLAN.md but **not implemented**; current
  protection is device PoP + short-lived challenges + revocation.
- Independent adversarial reviews (multiple cycles, including delta
  reviews at feature freeze with isolated canary/privacy probes) are
  complete and their confirmed findings fixed. Manual Mac + Cloudflare
  Tunnel + iPhone acceptance on a physical device is still performed by
  the maintainer before any stable release; this build is a release
  candidate until then.
- Revocation/expiry linearization: queued SSE snapshots are dropped after
  revocation/expiry checks, but an SSE write already in progress can complete
  after the administrative revoke call returns (at most one pre-revocation
  snapshot; documented exception). Strict no-bytes-after-return would require
  canceling in-flight writes; not claimed.
- Confidentiality rests on the E2EE channel (point 11): the tunnel edge
  (including Cloudflare) and any network observer see ciphertext and
  metadata only, and cannot deliver the client. The remaining hosting
  trust assumption is the independent verifier origin (GitHub Pages):
  it must deliver an honest bootstrap; rc does not claim protection
  against a compromised verifier origin. Device-bound proof of
  possession and pair-time Mac identity pinning bind the enrolled
  device to the pinned Mac key, so a stolen cookie alone authorizes
  nothing. iOS WebCrypto/IndexedDB persistence behavior (script-storage
  eviction in Safari tabs vs Home Screen apps vs Brave) requires
  real-device validation; a lost device key means revoke + re-pair by
  design.
- No WebAuthn/passkeys: cookie persistence depends on Safari/iPhone; users should
  rely on device passcode/biometric lock; passkey integration is future work.
- An external (owner-run) tunnel is not supervised: rc status/doctor do
  not monitor it, and `rc off` does not stop it (its traffic reaches the
  closed gated socket). The managed Cloudflare Tunnel
  (tunnel_mode=managed) IS supervised by the daemon, started/stopped by
  `rc on`/`rc off` and TTL expiry, and its state is reported by
  rc status/doctor.
- The local-only loopback HTTP cookie is not `Secure` (plain HTTP
  localhost). Never forward the plain HTTP listener through a tunnel
  (it is unbound when E2EE is configured) or bind non-loopback.
- Global rate limits (enroll/auth-fail/API) can cause temporary denial for
  legitimate users under abuse; no per-IP due loopback tunnel source; could evolve
  to per-device/per-token limits.
- Same-user processes are trusted; local admin socket/filesystem boundary does not
  defend against same-user malware/root. Session allowlisting is not an OS sandbox.
  In particular, a same-user process that unlinks `daemon.lock` while a daemon is
  alive can make lifecycle wait helpers treat it as gone; such a process can
  already kill the daemon or read its 0600 state, so this adds no boundary.
- The tunnel host is trusted for availability; it can observe connection
  metadata and block traffic, though not decrypt the E2EE channel.
  Tunnel, DNS and Cloudflare account operations are external user
  responsibilities.
- Cloudflare Tunnel mode trusts Cloudflare for availability only: the
  browser TLS terminates at the edge, but the application payload is
  E2EE ciphertext end-to-end, so the edge observes metadata, not
  terminal contents, prompts or input. Cloudflare
  account/domain/tunnel/credentials are external and user-managed;
  `rc install`/`uninstall` do not manage DNS or Cloudflare resources;
  `cloudflared` and Cloudflare terms are outside rc's trust and
  supply-chain boundary. The only rc origin for public hosts is the
  loopback E2EE listener; the plain HTTP listener is bound only in
  local-only mode, and there is no proxy mode.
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
