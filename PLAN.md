# rc — Plan (P0)

`rc` is a minimal, self-hosted, harness-agnostic remote control utility for terminal
applications, initially AI coding agents running inside tmux. P0 is a local-only proof
of concept; remote transport is explicitly out of scope until P0 passes independent
security review.

## Constraints

- Go standard library only; vanilla embedded HTML/CSS/JS in one executable.
- No npm, Node.js, CDN, frameworks, databases, Docker, telemetry or auto-update.
- macOS arm64 first; Linux arm64/amd64 later. Prefer mature system tools.
- tmux is the terminal backend. Never own or mutate session lifecycle.
- Never interpolate user input into shell commands; use argv subprocesses.
- Render untrusted terminal output as text (`textContent`), never HTML.
- No public network endpoint. No background tmux polling without connected clients.
- Multiline paste and submit are distinct operations. No automatic input replay.
- Keep PLAN.md, SECURITY.md and STATE.md current for handoffs.

## Inspected environment

- Go 1.27.5, darwin/arm64; tmux 3.8a at `/opt/homebrew/bin/tmux`.
- macOS 26.5.2, 8 CPUs, 16 GiB RAM.
- Existing tmux sessions were left untouched; research and tests use isolated
  disposable servers with `TMUX`/`TMUX_PANE` removed from the environment.

## Backend research and choice

### Snapshot polling with `capture-pane` (chosen)

- `tmux capture-pane -p -t <pane> -S -<maxLines>` returns tmux-rendered plain text
  (no ANSI attributes unless `-e`), including bounded scrollback; results are
  trimmed to the last maxLines rows including visible rows. No ANSI emulator.
- Spawns a short-lived tmux client per poll; the daemon never attaches a client,
  never resizes panes and owns no tmux session/resources.
- Polling is driven by an in-process hub and runs **only while at least one SSE
  subscriber exists**. No clients => zero tmux commands, only an idle goroutine.
- Default interval 350 ms; snapshots are deduplicated server-side before broadcast.
  Capture is bounded by max lines and a streaming tail buffer that caps bytes.

### tmux control mode (`tmux -C attach`) (rejected for P0)

- Streams `%output` notifications and command framing, but requires an attached
  tmux client. Tested: plain control attach kept `100x30` dimensions, but
  `refresh-client -C 60x15` resized the pane to `60x15`; a persistent client also
  changes client counts/status and can interact with settings such as
  `destroy-unattached`. It couples daemon lifetime to tmux client state and emits
  raw ANSI output that would need emulation or snapshot reconciliation.
- Hybrid event-triggered snapshots (control-mode notification triggers a
  `capture-pane`) keep the persistent-client drawbacks and add protocol parsing.
  Deferred until measurements show polling is insufficient.

### tmux primitives

- `load-buffer -b <generated> -`: reads exact bytes from stdin. Avoids temp files,
  shell interpolation and argv length limits. Buffer names are daemon-generated
  (`rc-<pid>-<counter>`), never user input.
- `paste-buffer -p -r -d -b <generated> -t <pane>`: `-r` preserves LF multiline
  content, `-p` inserts bracketed-paste markers when the application requested
  bracketed paste, `-d` removes the buffer. Default tmux sanitization is kept
  (no `-S`), so ESC/control bytes become visible text; pasted input cannot inject
  a bracketed-paste terminator or terminal escapes. On failure the daemon runs
  `delete-buffer` best-effort.
- Bracketed paste matters: without it, LF/CR in a canonical-mode tty can submit
  lines. The daemon queries `#{bracket_paste_flag}` and refuses any paste containing
  LF/CR unless the target reports bracketed paste enabled. CR bytes are rejected;
  UI/API use LF line endings. Pasting never includes Enter; Enter is a separate key.
- `send-keys -t <pane> <key>`: only whitelisted tmux key names mapped from fixed
  API values (`enter`, `escape`, `ctrl-c`, `tab`, arrows) are sent. User text is
  never passed through `send-keys`.
- All command targets are tmux IDs (`$N`, `%N`) validated against strict regexes;
  session names and request input never become tmux targets or format strings.
  Allowed tmux commands: `list-sessions`, `list-panes`, `display-message`,
  `capture-pane`, `load-buffer`, `paste-buffer`, `delete-buffer`, `send-keys`.
  No `run-shell`, `source-file`, `new-session`, `kill-session`, `resize-*`,
  `set-option`, `bind-key`, `refresh-client`, `attach-session` or `pipe-pane`.

## P0 architecture

- Single Go binary. CLI: `rc -share <session-name> [-share ...]`; binds
  `127.0.0.1:8787` by default. Non-loopback bind addresses are rejected.
- Sharing is an explicit per-session-name allowlist; no shares means no access.
  Authorization is re-checked from tmux metadata on every request and poll, so
  renamed/replaced/unshared sessions fail closed (API returns 404 for both missing
  and unshared sessions).
- HTTP server: loopback bind check, Host loopback allowlist (DNS-rebinding
  protection), Origin match if present, custom `X-RC-CSRF: 1` header plus JSON
  Content-Type for mutations, strict CSP, no CORS headers, no-store, body limits,
  timeouts, bounded SSE clients, response write deadlines.
- SSE hub: one subscription channel (size 1, latest wins) per client/session;
  one hub polling loop for all active sessions; broadcasts only changed snapshots;
  stops all tmux work when the last subscriber disconnects.
- UI: mobile-first, session selector, selectable `<pre>` terminal, copy snapshot,
  multiline composer with separate **Paste** and **Enter** buttons, Esc, Ctrl+C,
  Tab and arrow keys, connection/paste-mode status. All untrusted values are set
  via `textContent`. Assets are embedded and served with a strict CSP.

### HTTP API (JSON; all errors JSON)

- `GET /` + `/app.css`, `/app.js` — embedded UI.
- `GET /api/sessions` — currently shared sessions only.
- `GET /api/sessions/{id}/snapshot` — bounded plain-text snapshot + metadata.
- `GET /api/sessions/{id}/events` — SSE `snapshot` / `unavailable` events.
- `POST /api/sessions/{id}/paste` — `{"text":"..."}` literal bracketed paste,
  no Enter.
- `POST /api/sessions/{id}/keys` — `{"key":"enter|escape|ctrl-c|tab|up|down|left|right"}`.

## Tests

- Argument/command injection: malicious session names and paste text with shell
  metacharacters, subprocess argv checks, no shell side effects, generated buffer
  names, key whitelist.
- Untrusted terminal output: `<script>`/img/escape output captured as text, JSON
  encoding, CSP and no-`innerHTML` static checks, static asset safety.
- Session isolation: unshared session absent from list and all endpoints 404;
  shared cannot target another session; renamed session loses access.
- Input validation: IDs, JSON, size limits, CR/NUL/UTF-8, unknown keys, wrong
  method/content-type/CSRF/Origin/Host.
- Concurrency: parallel subscribers/pastes/keys, race detector, hub unsubscribe
  races, buffer cleanup.
- Resource limits: max lines/bytes, max SSE clients, bounded queue, no polling with
  zero clients, server/client timeouts, shutdown.
- Integration tests run against an isolated tmux server (`TMUX_TMPDIR`, `TMUX`
  unset) and never touch existing sessions.

## Future phases (design only)

- **P1 Auth/local hardening**: explicit device pairing, per-device revocable tokens,
  secure credential storage (macOS Keychain preference), CSRF/origin/CSRF tokens,
  localhost process boundary caveats, audit logs without terminal contents.
- **P2 Remote transport**: evaluate OpenSSH local/reverse forwarding, transparent
  TCP relay with TLS 1.3, and direct WireGuard. Recommendation to evaluate first:
  keep `rc` loopback-only and tunnel with OpenSSH or WireGuard (mature, auditable,
  no custom crypto); TLS relay needs cert/rotation work and is larger. No remote
  implementation before P0 + independent security review.
- **P3 Productionization**: launchd, reconnect/backoff, bounded queues, input
  deduplication/idempotency (never replay potentially executed input), recovery,
  iPhone PWA usability.

## Open issues / limitations

- P0 has no authentication: any local process (and any browser page not blocked by
  origin/CSRF checks) may reach the loopback port. Do not expose beyond loopback.
- Multiline paste requires target bracketed-paste support; alternate-screen TUIs
  may have no tmux scrollback.
- Session sharing is keyed by session name; a newly created session with a shared
  name is visible (its tmux session ID changes). Re-check on every poll/request.
- `rc` inherits `TMUX`/`TMUX_TMPDIR` environment, so it talks to the tmux server of
  the launch environment.
- No shell/tmux config sandbox: tmux server hooks from the user's own config are
  trusted. Single local user assumed.
