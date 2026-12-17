# rc — Security Model (P0)

## Status and scope

P0 is a **local-only proof of concept with no user authentication**. It binds only
to a literal loopback address, shares only explicitly named tmux sessions, and must
not be exposed on a LAN/WAN or through a public tunnel before P1 and an independent
security review. Security, auditability and minimalism take priority over features;
security checks fail closed.

## Assets and trust boundaries

- **Assets**: terminal output (may contain secrets/code), pasted input and
  keystrokes, control over shared agent sessions, tmux server state and paste
  buffers, local browser integrity.
- **Trusted**: local OS user account, installed Go toolchain/tmux binary, user's
  tmux configuration, the local operator's browser on the same machine.
- **Untrusted**: terminal output and pane titles/session names (data, never HTML or
  commands); HTTP request input; other browser origins; remote network (no endpoint).
- **P0 out of scope / not protected**: other processes running as the same user
  (they can already access the tmux socket and keychain), other local users reaching
  loopback, malicious local browser extensions, a compromised tmux server/binary.

## Threat model

| Threat | Actor / vector | P0 control | Residual / next |
| --- | --- | --- | --- |
| Remote network exposure | Internet/LAN client | Bind validated loopback (`127.0.0.1`/`::1`); listener re-checked; no remote transport | P1 auth + P2 tunnel review |
| DNS rebinding / foreign browser page | Malicious website | Host must be loopback name; Origin if present must match request host; no CORS headers; mutations require `Content-Type: application/json` + `X-RC-CSRF: 1` (CORS preflight); CSP `default-src 'self'` | P1 CSRF token/auth |
| Cross-site form/fetch mutation | Malicious page / local process | Custom header + content-type + Origin/Host checks; non-allowlisted methods/paths rejected; P0 local processes still can call | P1 device auth, CSRF secret |
| Shell/command injection | Session names, paste text, keys, URL IDs | `exec.CommandContext` argv only; fixed tmux command set; validated `$N`/`%N` IDs; generated buffer names; stdin for buffer load; key whitelist; no `run-shell`/format expansion of input; no user text in `send-keys` | Add argv/fuzz tests in later phases |
| Terminal escape / bracketed-paste injection | Pasted text or untrusted pane output | tmux default paste sanitization retained (no `-S`): ESC/control bytes become visible text; no raw `send-keys` text; CR and NUL rejected; multiline paste refused unless target reports bracketed paste; separate Enter | Verify target CLI behavior on upgrades |
| Stored XSS in UI | Untrusted terminal output / session names | JSON-encoded API; UI sets all untrusted data via `textContent`; no `innerHTML`/`eval`; strict CSP, `nosniff`, `no-referrer`, `no-store` | Static/UI tests; future CSP review |
| Session data leak | Request for another tmux session | Explicit name allowlist; list filters; every request/poll resolves tmux metadata and checks current name; missing and unshared both return 404 | Per-device session scoping in P1 |
| Input replay / accidental submit | Reconnect, UI misuse | No persisted/queued input; paste and Enter are separate endpoints/buttons; hub only replays no input; UI clears composer on successful paste only | P3 dedupe design, never auto-replay |
| Session lifecycle damage | Daemon crash/restart/shutdown | Never attach, create, kill, resize, rename or change options; only read/capture/paste/send keys; buffers are uniquely named and deleted; shutdown closes HTTP only | tmux upgrade review |
| Resource exhaustion | Many clients/large bodies/large panes | Max SSE clients (`8` default, 503 beyond); max body 64 KiB; max capture 2000 lines / 256 KiB tail; bounded channel size 1; per-tmux timeout 5 s; write deadline; HTTP header/read limits; capture tail buffer bounded memory | Add load tests; tune in P3 |
| Background activity when idle | Daemon polling | Hub polls only while >=1 SSE subscriber; zero tmux subprocesses without clients (measured in STATE.md) | Keep invariant in tests |
| Telemetry / updates | Daemon | No telemetry, analytics, CDNs or update code; assets embedded | Maintain |

## Security invariants (P0)

1. **Fail closed**: missing/invalid/renamed/unshared session => deny (404);
   invalid input/headers/origin/host => deny; no shares => empty list/no access.
2. **Loopback only**: `net.Listen` host must be literal `127.0.0.1` or `::1`; the
   bound socket IP is re-checked with `IsLoopback()`. Default `127.0.0.1:8787`.
3. **Explicit sharing**: `-share <session-name>` allowlist only; names matched
   exactly against tmux `#{session_name}` resolved from validated session IDs.
4. **No shell/tmux interpolation**: subprocess argv slices; constant format
   strings; IDs validated; tmux binary path fixed at startup; no `sh -c`.
5. **No session mutations**: allowed tmux commands are read/capture plus scoped
   paste/delete-buffer/send-keys on the resolved pane ID. No attach/resize/kill/
   create/set-option/hooks/run-shell. Session dimensions are untouched.
6. **Literal, separate paste**: `load-buffer` stdin -> `paste-buffer -p -r -d`;
   default control-char sanitization; CR/NUL rejected; multiline requires
   `#{bracket_paste_flag}` = 1; Enter is a distinct whitelisted key request.
7. **Untrusted output is text**: `capture-pane` without `-e`; JSON encoding;
   DOM `textContent`; CSP; no HTML interpolation.
8. **Bounded resources**: body/capture/client/channel/timeouts documented above.
9. **Lifecycle independence**: rc owns no tmux session/client/buffer after a
   request; crash/shutdown affects only the HTTP server.
10. **Origin/CSRF**: Host loopback allowlist; `Origin` must equal `http://<Host>`
    when present; mutations require JSON content type + `X-RC-CSRF: 1`; no CORS
    preflight support; `OPTIONS` not allowed on mutating routes.
11. **Response hardening**: CSP `default-src 'self'; connect-src 'self'`, no inline
    script/style, `frame-ancestors 'none'`, `base-uri 'none'`, `form-action 'none'`,
    `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
    `Cache-Control: no-store`.
12. **No replay**: input is never queued/retried; disconnect drops it; UI clears
    only after a successful paste response.

## tmux-specific notes

- Targets are tmux IDs from `list-sessions`/`display-message`, validated:
  session `^\$[0-9]+$`, pane `^%[0-9]+$`.
- Paste buffers: unique name `rc-<pid>-<counter>` (safe charset), always deleted
  with `-d`; best-effort `delete-buffer` on error. Buffer contents never appear on
  argv or on disk. A hard crash between `load-buffer` and `paste-buffer` could
  leave one `rc-*` buffer in the tmux server until manually deleted; P1 should
  add startup/periodic cleanup or avoid residual buffers if feasible.
- `paste-buffer -r` preserves LF; default vis sanitization converts ESC/controls
  to visible text, preventing terminal escape injection and premature bracketed
  paste termination. `-S` is not used.
- Multiline paste check uses fresh `#{bracket_paste_flag}` metadata. This prevents
  early line submission in canonical-mode targets without bracketed paste.
- Alternate-screen TUIs may not provide scrollback history; snapshots capture the
  visible tmux screen in that case.

## Resource limits (defaults)

| Limit | Default | Behavior |
| --- | --- | --- |
| Bind address | `127.0.0.1:8787` | non-loopback rejected at startup |
| SSE clients | 8 (1..64) | 503 when full |
| Poll interval | 350 ms (>=50 ms) | only while subscribers |
| Capture lines | 2000 (1..10000) | `capture-pane -S -N`, trimmed to last N rows incl. visible |
| Capture bytes | 256 KiB (4 KiB..1 MiB) | bounded tail buffer preserving newest output, `truncated` flag |
| Paste/key body | 64 KiB | 413 via `http.MaxBytesReader` |
| tmux command timeout | 5 s | killed via context; errors fail closed |
| HTTP headers/read | 16 KiB / 5 s read header | server rejects/ closes |
| SSE queue | 1 latest event | drop-oldest-latest broadcast |
| SSE write deadline | 10 s per write | slow client disconnected |
| Paste text | <= 48 KiB / no NUL / no CR | 400/413 |

## P1 — authentication and local hardening (design only)

- Explicit pairing/authorization UX from localhost; high-entropy per-device tokens
  stored server-side as hashes, never logged; revocation per device; fail-closed
  when credential store missing/unreadable.
- Secure credential storage: prefer macOS Keychain for device secrets; if file
  storage is used, mode 0600, random tokens, standard-library KDF/HMAC only, no
  invented crypto. Cookies: HttpOnly, SameSite=Strict, Secure where applicable;
  CSRF token bound to session/device; strict Origin/Host checks; rate limiting.
- Local hardening: drop privileges if feasible later, avoid logging prompts/output,
  optional launchd sandbox, audit log of auth/control actions (no terminal text).

## P2 — remote transport evaluation (design only; not implemented)

Options: (a) OpenSSH local/reverse forwarding keeping rc loopback-only; (b) explicit
TCP relay with TLS 1.3; (c) direct WireGuard. All avoid custom cryptography.
Recommendation: keep rc loopback-only and tunnel via OpenSSH or WireGuard first
(smallest auditable code, mature implementations); a TLS relay adds cert/relay
surface and is not preferred initially. P1 device auth is required even inside a
tunnel. No remote transport until P0 passes and this architecture is independently
reviewed.

## P3 — operations (design only)

launchd service, automatic reconnect with backoff, bounded queues, idempotency keys
for input dedupe, explicit user confirmation if replay is ever requested, recovery
that never replays potentially executed input, iPhone PWA usability.

## Unresolved security issues

- P0 loopback port has no authentication: any local process can use it; another
  local user may connect to loopback. P1 is mandatory before broader use.
- Same-user tmux socket access and tmux hooks from the user's own config are
  trusted; rc does not sandbox tmux.
- Browser clipboard permissions/behavior vary by iOS Safari; copy is best-effort.
- Polling trusts tmux's rendered snapshot; terminal escape sequences are parsed by
  tmux, not rc. tmux vulnerabilities are out of scope (system package).
- Session sharing by name means a replacement session with the same name becomes
  shared; documented, revisit with explicit session ID pinning if needed.
- Independent security review of P0/P1/P2 has not yet been performed.
