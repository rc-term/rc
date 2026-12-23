# rc native runtime — design record

Status: **complete** on `feat/native-runtime` (from `feat/cf-e2ee` @
checkpoint `1c6a8eb`). tmux has been removed from RC (production code,
tests, install prerequisites); the keeper runtime below is the only
terminal backend. This document is the design and operations record;
PLAN.md keeps the historical backend decision with a close-out note.
Nothing has been pushed, published or installed production-wide;
migration of live machines is via `make install` + `rc restart`, which
never touch running keepers (section 7).

## 1. Incident root cause (why tmux goes)

An unqualified `tmux kill-server` in a new shell targeted the production
default socket and terminated RC and unrelated sessions at
once. The failure was operational, amplified by one shared failure domain
(one server process owning every session). Decision: eliminate tmux from
RC entirely. RC becomes a self-contained runtime for persistent
interactive CLIs with one failure domain per session.

Non-negotiable test-isolation consequence (applies forever): fault
injection only ever targets test-owned processes in unique temporary
runtime directories, addressed by exact verified handles. Never
`tmux kill-server` unqualified, `killall`, `pkill`, or cleanup by
executable name. If isolation cannot be established, abort the test.

## 2. Roles and failure domains

One Go binary (`CGO_ENABLED=0`, no new modules), three roles:

- **Keeper** (`rc __keep <session-dir>`, hidden): one independent OS
  process per session. Owns the PTY master, the child CLI, output
  draining, the keeper-side terminal emulator, session metadata and a
  private Unix IPC socket. `Setsid`-detached from launcher, client and
  server. Death of a keeper kills only its own child (documented: child
  survival after keeper death/OS reboot is NOT guaranteed; no
  checkpoint/restore of process memory is claimed).
- **Local client** (`rc run`, `rc attach`): raw PTY passthrough to the
  keeper over IPC. Owns no process and no PTY. Killing it, closing the
  window, or losing the connection never terminates the CLI. Local
  terminal restoration is the client's job (saved termios restored on
  every exit path except SIGKILL, which nothing can catch; `reset`
  recovers).
- **Remote server** (existing daemon): discovers keepers from the
  runtime directory, proxies the existing authenticated E2EE/HTTP
  transport to them. Owns no PTY, no child. Disposable and independently
  restartable; `SIGKILL` of the server must not affect any keeper
  (acceptance-tested).

No central supervisor. Discovery is decentralized: scan
`<RC_HOME>/run/<session-id>/meta.json`, verify keeper PID + process
start token. Losing an index cannot kill sessions because there is no
index.

## 3. PTY implementation decision

Evaluated options (Darwin ARM64 first, Linux path preserved):

| Option | Verdict |
| --- | --- |
| `github.com/creack/pty` | Mature and small, but a new module fetch + vendoring churn for ~150 lines of ioctl plumbing; its Winsize helpers also assume master-side sizing that Darwin rejects (below). Rejected for v1; revisit if the hand-rolled layer proves fragile in soak tests. |
| cgo `openpty(3)` | Correct but breaks the `CGO_ENABLED=0` reproducible build. Rejected. |
| Hand-rolled stdlib `syscall` ioctls | **Chosen.** Zero new dependencies (`make deps-check` allowlist unchanged), fully auditable, compile-time dependencies = Go stdlib only. Platform surface isolated in three small files. |

Darwin facts established empirically on this machine (macOS 26.5,
Darwin 25.5, Go 1.27.5), verified against SDK headers
(`sys/ttycom.h` in MacOSX26.2.sdk) and live probes:

- Sequence: open `/dev/ptmx` → `TIOCPTYGRANT` `_IO('t',84)` →
  `TIOCPTYGNAME` `_IOC(IOC_OUT,'t',83,128)` (128-byte name buffer) →
  `TIOCPTYUNLK` `_IO('t',82)` → open slave by returned path. The slave
  is created root:tty 0620; without grant its open fails `EACCES`.
  `TIOCGPTN`/`TIOCSPTLCK` (Linux/FreeBSD numbers) return `ENOTTY` here.
- Winsize ioctls work on the **slave** fd only; the master returns
  `ENOTTY` for `TIOCSWINSZ`. Winsize must be set on the exact slave fd
  later handed to the child; a close/reopen of the slave resets it to
  0x0. The keeper therefore sets size on its slave fd before spawn.
  Resizes after spawn reopen the slave by name (keeper retains the
  path), set size, close — the `SIGWINCH` is delivered by the ioctl.
- Child: `SysProcAttr{Setsid:true, Setctty:true, Ctty:0}` with the
  slave as stdio gives a real controlling terminal (`/dev/tty` opens,
  job control works). Keeper closes its slave copy after `Start` so
  master EOF (`EIO`) tracks child+grandchildren lifetime; child exit
  itself is detected via `cmd.Wait`.
- Linux path (best-effort, same shapes): `/dev/ptmx` +
  `TIOCSPTLCK` unlock + `TIOCGPTN` unit → `/dev/pts/N`; winsize works
  on the master, but the keeper uses the same slave-fd sizing helper
  for symmetry.

Gotcha recorded: Python `pty.openpty()` appears to fail here because
`os.ttyname(master)` raises `ERANGE` (Darwin `ttyname` on a master is
broken); `ptsname` via `TIOCPTYGNAME` is the reliable route.

## 4. Terminal state decision (no second tmux, no raw-replay hope)

A raw byte ring cannot reconstruct screen state after reconnect for
modern agent CLIs (cursor addressing, alt screen, erase, wide chars).
Chosen composition (spec option A+C hybrid):

- **Keeper-side VT emulator** owns screen grid + bounded scrollback for
  the session, always running, single instance. It is the only entity
  allowed to answer terminal queries (CPR/DA). Local passthrough is
  raw; while a local client is attached the emulator suppresses query
  responses (iTerm2 answers); with no local client the keeper answers
  exactly once. Multiple remote observers share the one emulator, so
  responses can never duplicate.
- The emulator renders snapshots as **styled text** (SGR CSI only),
  byte-compatible with the existing `Snapshot` JSON and browser
  renderer. The mobile UI, verifier and bundle contracts do not change.
- Subset implemented (documented, fail-safe: unknown sequences are
  consumed and ignored, never fatal): UTF-8/wide/combining cells,
  CR/LF/BS/TAB/IND/RI/NEL, cursor addressing, ED/EL/IL/DL/ICH/DCH/ECH,
  insert mode, autowrap+pending-wrap, wrap-off, origin mode, DECCKM,
  alternate screen (47/1047/1049), save/restore cursor, DEC special
  graphics charset, SGR incl. 256/RGB, bracketed paste mode, CPR/DA
  queries, resize (truncate/pad; scrolled lines enter scrollback).
  OSC (incl. clipboard 52 and hyperlinks 8), DCS/APC/PM are consumed
  and dropped — terminal output can never reach the phone clipboard or
  create links. Mouse modes are tracked but never generated remotely.
- Known v1 limits: no line-rewrap on resize (content preserved,
  wrapped lines are not rejoined), ZWJ emoji feel naive per-codepoint,
  no sixel/graphics. Each is a rendering-fidelity limit, never a
  correctness/safety one.

## 5. IPC, discovery, identity

- Runtime dir: `<RC_HOME>/run/<sid>/` (0700), sid = 24 hex chars (96-bit
  random). Files: `s` socket (0600), `meta.json` (0600, atomic
  tmp+rename), transient `launch.json` (0600, read-and-deleted by the
  keeper at startup; carries argv/cwd/env exactly once — env is never
  persisted). Short socket path keeps Darwin `sun_path` (~104 B) safe;
  startup fails closed if the path is still too long.
- Framing: `[type u8][len u32 BE][payload]`, max frame 1 MiB, versioned
  hello (`proto=1`; this build accepts `[1,1]`). Types cover hello,
  raw input, resize, ping, snapshot/meta requests, stop (control role
  only), output, snapshot, exited, error, pong. Slow consumers get a
  bounded outbound queue and are dropped; the drain loop never blocks
  on a client.
- Identity: `keeperPid` + kernel process-start token (Darwin
  `KERN_PROC` start time; Linux `/proc/<pid>/stat` starttime). PID-only
  trust is never used; stale metadata is detected, never acted on.
- Socket paths must fit the platform `sun_path` limit (~104 bytes on
  Darwin): `rc run` fails closed with a clear error if `RC_HOME` is too
  deep. Keep `RC_HOME` short (the default `~/.rc` always fits).
- IPC roles are self-asserted by same-uid clients (the 0700 runtime
  directory + 0600 sockets are the boundary). A malicious same-user
  process could impersonate a control/local client to a keeper whose
  socket it can guess — but such a process can already signal sibling
  keepers, so this adds no privilege beyond the documented same-user
  trust boundary (see SECURITY.md). Keeper-side validation still
  rejects paste-marker breakouts and enforces input ownership.
- Selectors (local commands): exact name, exact/prefix session id, or
  child/keeper PID **of an RC-managed session only** (arbitrary
  processes can never be attached by PID). Ambiguity → interactive
  selection (name, PID, command, cwd, state) on a TTY, listing + usage
  error off-TTY.

## 6. Input and resize ownership (shared input model)

- At most one **local controller**: a local attach owns local input
  and resize (stealing both from any previous local client, which
  is closed). Remote input is accepted alongside a local
  controller — phone and desktop share the same PTY queue, so
  frames serialize but concurrent typing on both sides can
  interleave at frame granularity. (A keeper started before this
  change still refuses remote input while local attached; the
  server maps that to 409 until the session is restarted.)
- Only the local controller resizes the PTY. Remote resize frames
  are ignored by the keeper (the server never issues them), so no
  phone/desktop oscillation is possible.
- Every input unit (local chunk, paste, key) is one IPC frame written
  to the PTY master as one serialized write: a paste never tears
  across frames, though a local chunk and a remote paste may land
  in either order. Detach (local `Ctrl+\`, abduco/dtach precedent,
  bracketed-paste-aware in the client) is distinct from `Ctrl+C`,
  child exit and shell exit; no tmux-prefix keys exist.
- Remote read-only, revocation and exposure TTL remain enforced
  server-side exactly as before; keepers expose no network surface
  and no process-launch API (only `rc run` locally launches).

## 7. Upgrade compatibility

- `make install` atomically replaces the binary; running keepers keep
  their old binary image (POSIX) and their sessions. `rc restart`
  restarts only the daemon; the new server rediscovers keepers by
  scanning (proto handshake per connection). A keeper with an
  incompatible proto is reported as such and **left running** — never
  terminated for a version mismatch. Supported range is declared in
  the hello exchange and enforced explicitly at first contact.
- Shares persisted by the tmux backend (identity = tmux server PID +
  `$N`) can never match a keeper session and fail closed after
  migration; re-share with `rc share <session>`. No upgrade requires
  stopping agents.

## 8. Backend interface (migration seam)

Server/daemon/admin/E2EE code talks to a narrow `Backend` interface
(list, meta, snapshot, text/key input). The keeper backend discovers
sessions per call (stateless server), caches one IPC connection per
subscribed session for snapshot polling, and translates keeper errors
to the existing status taxonomy. Tests use an in-memory fake backend
(synthetic sessions) so the E2EE/security suites no longer depend on
any terminal binary. The temporary tmux adapter was deleted at
close-out (Phase 5); there is no dual-backend maintenance period.

## 9. E2EE preservation

Noise NN handshake, enrolled P-256 device identity, pinned Mac
identity, transcript signatures, forward secrecy, replay protection,
bundle signature/version/rollback policy, single-device rule, finite
exposure TTL, read-only enforcement, immediate revocation, verifier
trust assumption, and "no plaintext at the relay" are untouched: the
migration swaps only the terminal backend behind `listExec` /
`captureShared` / `pasteExec` / `keysExec` / hub polling. Terminal
output remains untrusted input to the browser renderer (SGR-only
snapshots; OSC dropped at the keeper).

## 10. Phases and acceptance mapping

Phase 0 (this document + checkpoint `1c6a8eb` on `feat/cf-e2ee`) →
Phase 1 keeper/local UX → Phase 2 CLI compatibility (Muse, Codex,
Claude if present, zsh, python, synthetic TUI) → Phase 3 remote
integration → Phase 4 hardening + independent reviews → Phase 5 tmux
removal. The mandatory acceptance matrix (three keepers, SIGKILL
server/client/keeper isolation, slow reader, flood, upgrade with live
keepers, soak, measurements vs tmux baseline) is automated in
`native_acceptance_test.go` plus keeper/VT unit suites; measured
results are recorded in the Phase 4 docs update. No production
install, push or live-config change happens without explicit approval.

## 11. Close-out record (Phase 5)

Delivered on `feat/native-runtime`: native keeper/IPC/local client
(Phase 1), keeper-side VT snapshots compatible with the existing
browser/bundle (Phase 2), E2EE/HTTP reuse behind the `Backend`
interface (Phase 3), hardening from two independent reviews plus a
delta security review (Phase 4: drain-before-exit ordering, atomic
paste wrap + marker defense-in-depth at server/backend/keeper,
identity-bound input acks incl. queue-full refusal, bounded VT work
and snapshot cost, fail-closed group-kill identity checks), and full
tmux removal (Phase 5: production files, fixtures migrated to
`FakeBackend`/real keepers, doctor/launchd/install no longer require
tmux, Python browser harnesses ported to `rc run` keepers).

Measured (darwin/arm64, this machine):

- Binary: 13,565,762 bytes (`CGO_ENABLED=0`, trimpath), zero new modules
  (`make deps-check` allowlist unchanged).
- Keeper idle RSS ≈ 13.5 MiB per session (Go runtime baseline) + child.
  Baseline tmux server measured 3.7 MiB serving 3 sessions: keepers
  cost more aggregate RSS at many sessions; the trade buys one failure
  domain per session (no shared server to kill).
- `rc run --detach` to ready ≈ 0.5 s (single sample, includes spawn).
- Gates: `go test ./...` green (~80 s), `-race` keeper/VT/acceptance
  subset green, Linux cross-build green,
  `tools/ansi_browser_test.py` **PASS** on native keepers (parser,
  fixture rendering, streaming, select/copy, require_pop, revocation).
- `tools/e2ee_browser_test.py` passes fully (enrollment over the
  encrypted channel, snapshot, Send reaching the terminal, tamper
  rejection, revocation, privacy canaries). Getting there fixed three
  bundle-JS interop bugs preserved from the checkpoint: AES-GCM
  associated data was appended to the plaintext instead of passed as
  `additionalData`; X25519 `deriveBits` used the wrong params property
  (`publicKey` instead of `public`); and the ready frame was dropped
  by a phase race in the bundle's message pump. Physical iPhone
  acceptance remains the release gate for the phone side.

