# rc — State (P0 complete)

## Environment

- Go 1.27.5 darwin/arm64; tmux 3.8a at `/opt/homebrew/bin/tmux`.
- macOS 26.5.2, 8 CPUs, 16 GiB RAM.
- Repo initialized locally with remote `origin = local-remote`
  (branch `main`; initial local P0 commit created, not pushed at freeze).
- Existing default tmux sessions were not modified or terminated. Tests/research
  use isolated disposable `TMUX_TMPDIR` servers under `/tmp` with `TMUX`/
  `TMUX_PANE` removed; each test server is killed/removed in cleanup.

## Implemented (P0)

- `main.go`: flags (`-addr`, repeatable `-share`, `-poll`, `-max-lines`,
  `-max-bytes`, `-max-clients`), loopback-only listener re-check, graceful HTTP
  shutdown that never touches tmux sessions.
- `tmux.go`: argv-only tmux wrapper; validated `$N`/`%N` targets; commands limited
  to `list-sessions`, `list-panes`, `display-message`, `capture-pane`,
  `load-buffer`, `paste-buffer`, `delete-buffer`, `send-keys`. Bounded capture
  (lines + tail bytes), bracketed-paste metadata, unique buffer paste/cleanup,
  key whitelist. tmux default vis sanitization kept (no `-S`).
- `hub.go`: SSE hub polling only while subscribers exist; per-session dedupe;
  size-1 latest-wins channels; shared poll loop; stop on last unsubscribe/close.
- `server.go`: explicit name allowlist authorization on every request/poll;
  static assets; JSON API (`/api/sessions`, snapshot, SSE events, paste, keys);
  Host/Origin/CSRF/content-type checks; strict CSP/security headers; body,
  client, capture, timeout and write-deadline limits; fail-closed 404s.
- `web/`: embedded mobile-first vanilla HTML/CSS/JS; session selector, selectable
  `<pre>` output, copy snapshot, multiline composer with separate **Paste** and
  **Enter**, Esc/Ctrl+C/Tab/arrows, bracketed-paste indicator, reconnect backoff;
  all untrusted values via `textContent`, no inline script/style or CDN.
- Docs: `PLAN.md`, `SECURITY.md`, `STATE.md`, `.gitignore`.

## API quick reference

- `GET /`, `/app.css`, `/app.js`
- `GET /api/sessions`
- `GET /api/sessions/{id}/snapshot`
- `GET /api/sessions/{id}/events` (SSE; id is tmux session id like `$0`, URL-escaped)
- `POST /api/sessions/{id}/paste` `{"text":"..."}` headers `Content-Type: application/json`,
  `X-RC-CSRF: 1` (no Enter appended; multiline requires target bracketed paste)
- `POST /api/sessions/{id}/keys` `{"key":"enter|escape|ctrl-c|tab|up|down|left|right"}`

## Dependencies / verification

- Zero external Go modules: `go list -m all` lists only `rc`;
  `go list -f '{{if not .Standard}}{{.ImportPath}}{{end}}' -deps ./...` lists only
  `rc`; no `go.sum`.
- Zero frontend dependencies: no `package.json`, `node_modules`, CDN or external
  URLs in `web/`; HTML/CSS/JS are embedded via `//go:embed`.
- Exact verification commands (all pass at freeze):

```sh
go test ./...
go test -race ./...
go vet ./...
go build -trimpath -o /tmp/rc-p0 .
```

Run locally:

```sh
./rc -share <tmux-session>            # http://127.0.0.1:8787
./rc -share one -share two -poll 350ms -max-lines 2000
```

P0 has **no authentication** and must stay loopback-only until P1 + independent
security review. Implementation is frozen after the initial P0 commit; do not
start P1 or remote networking before independent review.

## Tests passing

`go test ./...` (pass), `go test -race ./...` (pass), `go vet ./...` (clean).
Coverage includes: hub idle/no-polling + dedupe + concurrent subscribe; tmux
tail/line bounds, metadata, list, capture, paste (literal/bracketed/sanitized),
Enter/Ctrl+C, buffer cleanup; HTTP static/CSP/no-innerHTML, Host/Origin/CSRF/
content-type, JSON/ID/body/text validation, session isolation/rename, malicious
session name, untrusted terminal output JSON escaping, paste/Enter separation,
SSE updates/dedupe/unavailable/client limit, concurrent paste/snapshot,
truncation and shutdown preserving tmux sessions/dimensions.

## Measured resource usage (actual, isolated tmux, 8-core arm64)

Method: built binary; one `/bin/cat` pane (100x30); sampled `ps` CPU time/RSS;
`rc` and tmux server pids tracked separately; default 350 ms poll. Approximate,
single run, rc process only + tmux server; macOS `ps` 10 ms CPU resolution.
At freeze: binary `go build -trimpath -o /tmp/rc-p0 .` = **9,969,138 bytes**
(darwin/arm64, ~9.5 MiB); source LOC: Go 1,347 + frontend 475 = 1,822; test LOC
1,389 (counted with `wc -l`).

| Condition | rc CPU | tmux server CPU | rc RSS |
| --- | --- | --- | --- |
| Idle, no SSE clients (4 s) | 0.000 s | — | ~11.3 MiB |
| 1 SSE client, static pane (5 s) | 0.060 s (~1.2% one core) | 0.010 s (~0.2%) | ~15.5 MiB |
| After disconnect, idle (3 s) | 0.000 s | 0.000 s | — |

- Snapshot dedupe: 1 SSE event over 5 s with unchanged pane.
- tmux command averages (50 runs each, full subprocess invocation): `capture-pane` 7.63 ms, `display-message` 8.19 ms, `list-sessions` 7.57 ms.
- Initial SSE snapshot: 23 ms. Update latency with 350 ms poll (8 samples, 80 ms
  gap after prior event): min 282 ms, avg 298 ms, max 367 ms.

## Decisions / invariants

- Backend: polling snapshots via `capture-pane` only while SSE subscribers exist;
  rejected persistent control-mode client (attaches client; explicit refresh-client
  resized test pane 100x30 -> 60x15; adds lifecycle/protocol complexity).
- Multiline paste semantics: `load-buffer` stdin -> `paste-buffer -p -r -d`;
  default tmux sanitization retained; CR/NUL rejected; LF allowed only when target
  reports `#{bracket_paste_flag}` = 1; Enter is always a separate request.
- Session sharing by exact current session name; revalidated from tmux metadata on
  every request and poll; missing/unshared both 404.

## Known limitations

- P0 has no authentication; any local process (and potentially other local users
  reaching loopback) can use the API. Loopback-only, no TLS, no remote transport.
- Same-user tmux socket access and user tmux configuration/hooks are trusted; no
  sandboxing of tmux or agent processes.
- Multiline paste requires target bracketed-paste support; CR/NUL are rejected and
  LF is refused unless `#{bracket_paste_flag}` = 1. Single-line paste only otherwise.
- Alternate-screen TUIs may not expose scrollback history through tmux.
- Session sharing matches current session name; a replacement session with the
  same name becomes shared under a new session ID.
- `rc` inherits `TMUX`/`TMUX_TMPDIR` environment and talks to that tmux server.
- A hard crash between `load-buffer` and `paste-buffer` can leave one `rc-*` tmux
  paste buffer until manually deleted (bounded window; documented in SECURITY.md).
- Copy to clipboard is best-effort and depends on browser permissions.
- No input persistence/queues/dedupe/replay; events are coalesced in memory only.
- Measurements are single-run/approximate; polling spawns short-lived tmux clients
  only while SSE subscribers exist.

## Unresolved / next

- P1 device pairing/revocation/secure credential storage and local hardening;
  independent security review of P0 before any P1/P2 work.
- P2 transport decision remains design-only: prefer keeping rc loopback + OpenSSH
  or WireGuard tunnel; no custom crypto; no remote code before review.
- P3: launchd, reconnect/dedupe/PWA polish, cleanup of residual paste buffers.
- Implementation frozen after initial local commit; remote configured, not pushed.
