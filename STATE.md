# rc — State (Release Candidate, post-remediation)

## Status

- Release candidate implementation is locally validated; external reviews and
  remediation are in progress. Not approved for public deployment until reviews
  and manual Mac + Cloudflare + iPhone acceptance complete.
- **Post-audit V1 finalization (not yet tagged/published; awaiting real-iPhone
  acceptance and an independent delta review):** enrollment-secret transport
  statements corrected everywhere (secret starts in the fragment, never appears
  in a URL/query or rc log, and is sent exactly once in the enrollment POST body
  over the configured TLS transport; the terminating edge/loopback hop is trusted
  for that one body and external body logging is outside rc's control). Atomic
  state writes now sync the parent directory after rename; a post-rename sync
  failure commits the visible state (`errSyncUncertain`) instead of rolling back
  to a snapshot disk no longer holds, so consumed enrollments/revocations are
  never resurrected in memory (pre-rename failures still roll back; fault-injection
  tested). Snapshot rendering parses ANSI once (`analyzeSnapshot`): styled
  segments and the exact plain copy text derive from a single parse, wrap-mode
  transforms run on segments, and the string path remains only as the
  segment-bound fallback — measured 14.0ms → 8.1ms median on a 2000-line colored
  fixture (headless Chrome, 5 runs). A dev-only Chrome/CDP regression harness is
  now in the repo (`make browser-test`, python3 stdlib only, isolated
  daemon/tmux; deliberately not part of `make check`). README tunnel lifecycle is
  foreground-first (Ctrl+C disconnects; persistent LaunchAgent optional/advanced)
  and every ```sh block pastes cleanly into zsh (no trailing comments).
- **V1 security hardening + final mobile refinements (post-freeze, pending
  real-device re-check):** unauthenticated requests to the root, pairing
  routes, app assets and manifest now return one identical generic `404`;
  the UI is served only to authenticated devices; enrollment is gated by a
  single-use path capability (`/pair/<capability>#<secret>`, GET/HEAD never
  consume, atomic redeem, indistinguishable failures) with the
  `X-Robots-Tag: noindex, nofollow, noarchive` header added. Terminal ANSI
  SGR styling (standard/bright/256/truecolor, bold/dim/italic/underline/
  inverse) is rendered safely from `capture-pane -e` via text nodes and
  validated styles only, with plain-text fallback and plain-text copy. Home
  header clipping on iPhone SE/Brave addressed (single safe-area source,
  standalone minimum top inset, non-shrinking header). Validated by Go tests
  (disclosure matrix, concurrent consumption, ANSI capture) and Chrome/CDP
  (pairing flow, header geometry at 320/375/390/430px portrait+landscape,
  colored/hostile ANSI fixtures, ~79–83% terminal utilization unchanged);
  Brave standalone status-bar behavior still needs the real-device check.
- **P0 mobile UX pass (post-freeze, pending V1 tag):** radical compact UI —
  single compact header (back/session name/status/`⋯` menu), terminal
  edge-to-edge, single-line composer with Send/Enter/Keys on one row,
  Follow/Wrap/font/Copy/Refresh/reading-mode/info in the overflow menu,
  jump-to-bottom chip, robust Follow (on by default, lands on latest output,
  suspends only on deliberate scroll-up/selection, survives reconnects and
  resizes), menu Refresh preserving draft and reading position, display-only
  separator clamp/blank-collapse with verbatim raw copy. Validated with local
  Chrome/CDP against isolated fixtures (before/after screenshots and DOM
  measurements recorded in the handoff): terminal utilization at 375×667
  improved from 40.6% to 82.6% of viewport height (composer collapsed,
  keyboard closed). Real iPhone SE acceptance remains the user's final gate
  before tagging V1.
- **First external review cycle reviewed commit
  `94f6823d04d80746d6312f6d0e1a60af24632a35`.** Reviews were independent,
  read-only, isolated, and ran in parallel against disposable clones:
  - **Muse** (OpenCode CLI v2.5.1, model `opencode-go/muse-ember-1.1#max`, max
    reasoning, existing OpenCode stored subscription, `--standalone --archived`):
    adversarial security review; verdict **CONDITIONAL PASS** (no remote auth/
    CSRF/injection/XSS bypass found; medium/low failure-handling and hardening
    findings).
  - **Luna** (Codex CLI 0.177.3, model `gpt-5.6-luna`, `model_reasoning_effort=max`,
    existing Codex auth/provider openai, `--ephemeral`): engineering/architecture
    review; verdict **BLOCKED** (four release blockers: uninstall bootout
    fail-closed, transactional share/revoke persistence, post-revocation SSE race,
    bounded shutdown flake).
  - Review artifacts (prompts, invocation metadata, logs, reports) are preserved
    outside the repository in the local review workspace under
    `rc-reviews/94f6823/{muse,luna}/` (not tracked, not pushed).
- **Remediation cycle 1** produced commit `19f7a6578936c6320f211448571c3c11cddce7db`.
  Focused **delta review cycle 2** was then run independently against 19f7a65:
  - Muse delta: **PASS** (all prior findings resolved; three low hardening notes
    N1 start lock leak, N2 flush-before-unlock ordering, N3 stale-socket UX).
  - Luna delta: **BLOCKED** (D-01 launchd probe error classification, D-02
    destructive purge path safety, D-07 Cloudflare `httpHostHeader` docs; plus
    D-03/D-04 rollback, D-05/D-06 cleanup, D-08 stale docs, D-09 SSE in-flight
    residual, D-10 nested-tmux test gap).
  - Delta review artifacts are preserved locally under
    `rc-reviews/19f7a65/{muse,luna}/` (outside repo, not tracked).
- **Delta remediation implemented** in commit
  `c1f679d75a302b67ad06df1e8e41d6f8cc5d10f0`. A focused **final delta review
  cycle 3** then ran independently against `c1f679d`:
  - Muse final delta: **PASS** (all claimed fixes verified, including against
    the real `launchctl` binary; no auth/CSRF/injection/XSS bypass; four
    hardening/doc/test notes F-final-1..4).
  - Luna final delta: **BLOCKED** on F-11 (`waitForDaemonGone` returned success
    on absent socket without checking the daemon flock), plus lifecycle
    hardening F-12 (hanging admin request ignored outer deadline), F-13
    (unsafe purge validated after plist/binary removal), F-14 (stale PLAN
    transport-validation claim).
  - Cycle-3 review artifacts are preserved locally under
    `rc-reviews/c1f679d/{muse,luna}/` (outside repo, not tracked).
- **Cycle-3 remediation implemented in commit
  `84502c7685306886e571da1abdc04a1924c517bd`** (all confirmed findings plus
  Muse F-final-1..4 notes; table below) with regression tests. A final narrow
  confirmation cycle 4 then ran independently on `84502c7`:
  - Muse cycle-4: **PASS**, no remaining blocker; F-delta-1 Info (symlink-variant
    fixture did not discriminate the Clean fix) fixed in the follow-up test/doc
    commit; F-delta-2 Info (same-user unlink of daemon.lock) accepted/documented.
  - Luna cycle-4: **CONDITIONAL PASS**, F-11 release blocker cleared, F-12/F-13/
    F-14 and prior D-01/D-02/D-07 confirmed resolved; no release-blocking code
    defect; N-01 Low test-evidence note (hanging-wait timing bound too broad)
    fixed in the follow-up test/doc commit; public deployment conditional on the
    external manual Mac + Cloudflare/OpenSSH + iPhone/Safari gate.
  - Cycle-4 artifacts are preserved locally under `rc-reviews/84502c7/`.
- Nothing has been pushed or published.
- Existing default tmux sessions were never modified or terminated. All tests and
  reproductions use disposable isolated `TMUX_TMPDIR` servers under `/tmp` with
  `TMUX`/`TMUX_PANE` removed; cleanup kills only isolated servers/directories.

## Consolidated review findings and remediation

| ID | Source | Finding | Status / fix | Regression tests |
| --- | --- | --- | --- | --- |
| F-01 | Luna | `rc uninstall`/`stop` ignored `launchctl bootout` errors; could remove plist/bin/data while daemon/tunnel kept running | Fixed: `bootout` returns sanitized error and verifies unloaded; Install/Stop/Uninstall fail closed; Uninstall waits for socket removal before deleting files | `TestLaunchdBootoutFailureFailsClosed`, `TestLaunchdInstallLifecycleFake` |
| F-02/F-03/F1 | Luna/Muse | Failed persistence left mutated shares/devices in memory, could resurrect revoked device on restart, and `Off` returned before closing streams | Fixed: transactional store snapshot/commit/rollback for Revoke, RevokeAll, AddShare, RemoveShare, ClearShares; single-save `Store.Off`; failed mutation returns error and leaves memory/disk/streams unchanged (operator retries); successful revoke/Off closes streams | `TestStoreMutationsRollbackOnPersistenceFailure`, `TestRevokePersistenceFailureIsTransactional`, `TestOffPersistenceFailureKeepsConsistentState` |
| F-04/T1 | Luna/Muse | Queued SSE snapshot could be written after revocation/expiry because `select` chose between ready channels | Fixed: SSE loop prioritizes revoked/expiry/done/context checks, reauthenticates before consuming/writing an event, and checks expiry time before every keepalive/snapshot | `TestSSENoSensitiveSnapshotAfterRevoke`, `TestSSERevocationTerminatesStreamAndInput`, `TestSSEDeviceExpiryClosesStream` |
| F-05 | Luna | `Daemon.Stop` blocked in hub close/tmux poll and flaky `TestDaemonTLS...` (2/10 failures); unbounded wait | Fixed: context-aware `hub.closeContext`/`WebServer.CloseContext`, shared shutdown context, short bounded graceful drain then forced server close, bounded serve wait; tunnel removed (below) | `TestDaemonStopBoundedWithStalledPoll`, `TestDaemonTLSRepeatedShutdown`, repeated TLS test |
| F-06 | Luna | `rc run` obtained pinned session identity then shared by mutable name | Fixed: admin `/admin/share` accepts exact `session_id/name/created/server_pid` and verifies live metadata atomically before sharing; `rc run` sends exact identity; cleanup kills only exact created identity | `TestAdminExactShareIdentity` |
| F-07/F2 | Luna/Muse | Dedupe key ignored action/session/payload; same ID silently acknowledged different input; cancellation could emit implicit 200 | Fixed: request ID keyed per device and bound to action+session+SHA-256 payload fingerprint; mismatch returns `409`; all dedupe errors write explicit JSON status (`409`/`503`) | `TestInputDedupeAndSerialization`, `TestDedupeErrorStatuses`, `TestRequestDeduper` |
| F-08 | Luna | `rc run` inside an existing tmux client invoked nested `attach-session` with warning | Fixed: `AttachSession` uses `switch-client -t <id>` when `TMUX` is present, else `attach-session`; helper tested | `TestAttachArgsNestedTmux` |
| F-09/F5 | Luna/Muse | Config/state decoders accepted trailing JSON/text | Fixed: strict second decode requires `io.EOF` for both `config.json` and `state.json` | `TestLoadOrCreateConfig`, `TestStoreStateValidationAndPermissions` |
| F-10/F3 | Luna/Muse | TLS private key permissions/ownership/symlink not checked despite docs | Fixed: `LoadTLS` requires regular file (no symlink), current-user ownership, no group/world bits; doctor fails via `LoadTLS` | `TestLoadTLSValidation`, `TestDoctorTLSValidation` |
| F4 (Muse) | Muse/Luna | Plain HTTP listener accepted public Host names; loopback HTTP config could carry non-loopback public hosts | Fixed: HTTP listener accepts loopback Host names only; TLS listener uses allowlist; `ValidateConfig` rejects non-loopback `public_hosts` unless `https` + TLS; host port and bracketed IPv6 normalized | `TestPublicHostNotAcceptedOnPlainHTTP`, `TestHostOriginHelpers`, `TestConfigValidation` |
| F6 (Muse) | Muse | P0 history still contained a personal remote identifier; our prior sanitization claim was inaccurate | Fixed: local history rewritten again with exact sanitization of P0 tree (remote identifier removed), generic author `rc maintainers <rc@example.invalid>`, old objects/reflogs purged; corrected audit uses explicit hyphen/username patterns across every reachable commit | Manual history scan (`git log --all -p`/`git grep` each commit) before push |
| T2 | Muse | Stale-socket unlink/dial race between daemons | Fixed: exclusive non-blocking `flock` on `~/.rc/daemon.lock` held for daemon lifetime; second daemon fails without touching socket; lock released after shutdown | `TestDaemonAdminLifecycle`, stale socket test |
| T3 | Muse | `__exec` accepted `env-*` files in any user-owned directory | Hardened: parent directory must also be private (no group/world bits) and current-user owned; symlink/file mode/owner checks retained; missing owner metadata fails closed | `TestExecHelper` (shared-dir case) |
| T4 | Muse | Minor validation/hardening edges | Fixed: Host port numeric validation, bracketed IPv6 normalization, constant-time token-hash compare, doctor warning for >90-day device TTL; `plistPathEnv` no longer copies full user PATH; unused `apiSessionRef`/`recentRequestIds` removed | `TestHostOriginHelpers`, `TestRenderPlistAndPathEnv`, `TestDoctorTLSValidation` |
| Arch | Luna/Muse | Integrated SSH tunnel supervisor added lifecycle/supervision/shutdown/attack surface; both reviewers recommended evaluating removal | **Removed** integrated tunnel code/config/CLI/doctor/status/tests (~650+ LOC); Cloudflare Tunnel remains recommended external, OpenSSH alternative documented as external command/LaunchAgent; rc serves only loopback HTTP/HTTPS | Removed obsolete tunnel tests; TLS tests remain |
| Cloudflare origin | Both | Verified loopback HTTPS origin vs authenticated loopback HTTP behind Cloudflare | **Decision: keep mandatory verified HTTPS origin for public HTTPS/Cloudflare.** Plain HTTP fails closed on Origin/scheme validation and never issues Secure/HSTS; HTTP-behind-proxy would need explicit trusted proxy mode/key derivation and adds permanent trust surface; `rc` never trusts forwarded/`Cf-*` headers. Cloudflare edge trust documented; external OpenSSH+TLS documented where relay must not see plaintext. | `TestPublicHostNotAcceptedOnPlainHTTP`, `TestDaemonTLSEnrollmentAndVerification` |

Non-blocking review observations accepted for manual/browser acceptance: no real
browser/Safari automation in the Go suite (static/asset tests + manual checklist),
terminal not an `aria-live` region (avoid noisy screen-reader updates), clipboard
behavior depends on iOS Safari. No unresolved reviewer disagreement remains.

### Delta review findings (cycle 2) and remediation

| ID | Source | Finding | Status / fix | Regression tests |
| --- | --- | --- | --- | --- |
| D-01 | Luna | `launchctl print` operational errors treated as job absent; Stop/Uninstall could proceed while unknown/loaded | Fixed: `launchd.loadState()` classifies only documented not-found markers as absent; all other errors propagate through Install/Start/Stop/Restart/Uninstall/bootout verification | `TestLaunchdPrintErrorFailsClosed`, `TestLaunchdBootoutFailureFailsClosed`, lifecycle test |
| D-02/N3 | Luna/Muse | `--purge` only lexically blocked few roots; symlinks/`/private/tmp`/cwd broad dirs could be targeted; stale socket UX trap | Fixed: canonicalize paths/symlinks, reject roots/home/cwd ancestors/broad system dirs, require dedicated rc leaf under home or temp roots, reject symlinked data dir, distinguish stale socket when flock free, 6 s wait; docs recovery | `TestSafeRemoveDataDirRefusesUnsafePaths`, `TestWaitForDaemonGoneStaleSocket` |
| D-03 | Luna | Failed enrollment persistence consumed valid pairing code | Fixed: restore enrollment entry and dirty state on failure; code retryable | `TestConsumeEnrollmentRollbackOnPersistenceFailure` |
| D-04 | Luna | Failed throttled LastSeen persistence left memory ahead of disk | Fixed: restore timestamp/dirty flag on save failure | `TestAuthenticateLastSeenRollbackOnPersistenceFailure` |
| D-05/N1 | Luna/Muse | Unix-socket listen failure leaked daemon flock | Fixed: `cleanup()` on every Start failure path including unix listen | `TestDaemonStartReleasesLockOnUnixListenFailure` |
| D-06 | Luna | Post-create tmux metadata failure/mismatch left created session alive | Fixed: cleanup exact newly created session ID on MarkManaged/metadata/mismatch failures | `TestCreateSessionWithEnvCleansCreatedSessionOnMetadataFailure` |
| D-07 | Luna | Cloudflare quick start did not pin Host header required by Origin validation | Fixed docs: sample includes `httpHostHeader: rc.example.com` (with port note), explicit TLS/Host/Origin validation step; no forwarded-header trust kept | `TestDaemonTLSEnrollmentAndVerification` (Origin/Host mismatch => 403), `TestPublicHostNotAcceptedOnPlainHTTP` |
| D-08 | Luna | README/PLAN claimed automated sshd/cloudflared transport test that was removed | Fixed docs: removed stale claims; explicitly manual external tunnel validation checklist; no in-process supervision/test claimed | Documentation audit; `rg` no stale test claims |
| D-09 | Luna/Muse | In-flight SSE write can complete after revoke call returns | Accepted/documented residual (at most one pre-revocation snapshot; queued snapshots blocked; no strict write-cancel linearization claimed). See SECURITY/STATE limitations | `TestSSENoSensitiveSnapshotAfterRevoke`, existing revocation/expiry tests |
| D-10 | Luna | Nested tmux only helper-level tested | Improved: `AttachSession` executes fake tmux with/without TMUX and verifies actual `switch-client`/`attach-session` argv/env; real pty/device nested client remains manual acceptance (external); no defect observed | `TestAttachSessionExecutesSwitchClientInTmux`, `TestAttachArgsNestedTmux` |
| N2 | Muse | `Stop` released socket/flock before state flush | Fixed: `store.Flush()` while flock still held, then remove socket/release lock; dedicated blocked-flush test proves lock/socket ownership cannot be released first | `TestDaemonStopFlushesBeforeUnlock`, shutdown tests |
| R1–R7 | Muse/Luna | Micro-race/residual notes (share removal vs input, `__exec` parent not pinned to RunDir/loader vars, shared connection sem, chmod window, install writes before bootout, dedupe API semantic change) | Evaluated/accepted within documented single-user/same-user trust model; SSE write and share/unshare in-flight exceptions documented; no new feature added | Documented in SECURITY/STATE |


### Final delta review findings (cycle 3) and remediation

| ID | Source | Finding | Status / fix | Regression tests |
| --- | --- | --- | --- | --- |
| F-11 | Luna | `waitForDaemonGone` treated absent admin socket as daemon-gone without checking daemon flock (startup/socket-removal window, `stop`/`uninstall --purge`) | Fixed: lock-aware wait checks `daemonLockHeld(dataDir)` first (no file/dir creation), keeps waiting while held, validates stale socket type/perms/owner fail-closed, fails at deadline; `Uninstall` keeps files/data while lock held | `TestWaitForDaemonGoneStaleSocket`, `TestUninstallPurgePreservesFilesWhileDaemonLockHeld`, `TestWaitForDaemonHelpers` |
| F-12 | Luna | Outer wait deadlines did not bound hanging Unix-socket admin requests (10 s client timeout per attempt) | Fixed: `adminClient.doContext` with per-attempt context derived from remaining outer deadline for `waitForDaemon`; `waitForDaemonGone` uses lock polling with deadline-bounded sleeps | `TestWaitHelpersBoundedWithHangingSocket` |
| F-13/F-final-2 | Luna/Muse | Unsafe purge target rejected only after LaunchAgent/binary removal (partial uninstall); custom `RC_HOME` restriction undocumented | Fixed: `validatePurgePath` preflight runs before any uninstall removal; `safeRemoveDataDir` uses same validator; purge allowlist/refusal documented in README/SECURITY | `TestUninstallPurgePreflightPreservesInstall`, `TestSafeRemoveDataDirRefusesUnsafePaths` |
| F-14/F-final-3 | Luna/Muse | PLAN still claimed removed disposable loopback sshd validation; SECURITY stale pending/purge descriptions | Fixed: PLAN separates TLS/mock tests from manual external Cloudflare/OpenSSH checks; SECURITY/STATE aligned; documentation audit test pins no stale sshd/cloudflared test claim | `TestDocsDoNotClaimRemovedSSHIntegration` |
| F-final-1 | Muse | `safeRemoveDataDir` symlink refusal bypass via trailing `/` or `/.` for direct callers (production `RC_HOME` was already cleaned) | Fixed: `validatePurgePath` applies `filepath.Clean` before `Lstat` symlink check; test covers `link`, `link/`, `link/.` and target survival | `TestSafeRemoveDataDirRefusesUnsafePaths` |
| F-final-4 | Muse | Test-strength claims: attach env unasserted, `MarkManaged` failure subcase missing, TLS error body not asserted, N2 ordering untested | Fixed: fake attach logs/asserts `TMUX` propagation; added `MarkManaged`-failure cleanup subcase; TLS 403 tests assert `invalid origin` body; added blocked-flush ordering test | `TestAttachSessionExecutesSwitchClientInTmux`, `TestCreateSessionWithEnvCleansCreatedSessionOnMetadataFailure`, `TestDaemonTLSEnrollmentAndVerification`, `TestDaemonStopFlushesBeforeUnlock` |
| F-delta-1 | Muse cycle 4 | Symlink purge test fixture pointed at `/private/tmp`, so it passed even if Clean-before-Lstat was removed | Fixed: added approved-leaf `rc-victim` fixture behind symlink; verifies refusal for `link`, `link/`, `link/.` and target marker survival | `TestSafeRemoveDataDirRefusesUnsafePaths` |
| F-delta-2 | Muse cycle 4 | Same-user unlink of daemon.lock can hide live daemon from wait helper | Accepted same-user tamper residual (no new boundary vs killing daemon/reading state); documented in SECURITY | Documentation only |
| N-01 | Luna cycle 4 | Hanging-wait timing assertion allowed 1500ms for 150ms outer deadline | Tightened both wait assertions to 750ms; still catches old 1s/10s regressions | `TestWaitHelpersBoundedWithHangingSocket` |


## Environment

- Go 1.27.5 darwin/arm64; tmux 3.8a (`/opt/homebrew/bin/tmux`).
- macOS 26.5.2, 8 CPUs, 16 GiB RAM.
- Zero external Go modules (`go list -m all` -> `rc`; non-standard deps -> `rc`);
  no `go.sum`; zero frontend packages/assets/CDN.
- `govulncheck` is not installed; not installed without approval. Run it in
  review/CI if available.

## Implemented features (corrected candidate)

- **Auth/local security**: single-use 256-bit enrollment codes (5m TTL, memory
  only, max 8 pending, `/pair#code` fragment, pair page clears fragment);
  independent device IDs and 256-bit tokens with SHA-256-only persistence in
  0600 state within 0700 `~/.rc`; HttpOnly/SameSite=Strict/Secure-on-TLS cookies
  (default 10-day expiry); device list/expiry/immediate revocation (`revoke`, `off`)
  closing SSE streams and blocking input; enrollment/auth-failure/API rate limits;
  strict Host/Origin/CSRF/content-type/JSON checks; no CORS; strict CSP/security
  headers; 0600 Unix admin socket + daemon flock (not mounted on TCP); WebAuthn/
  passkeys/mTLS deferred with rationale.
- **Remote transport (external only)**: no built-in tunnel supervisor. Cloudflare
  Tunnel Free recommended external Quick Start (user-owned account/domain/tunnel/
  credentials/DNS/ingress/Access/persistent `cloudflared` LaunchAgent) with
  generic placeholders; external OpenSSH reverse-forward command/LaunchAgent
  alternative; loopback HTTPS/TLS 1.3 origin by default (validated cert/hosts,
  regular owned 0600 key, no `InsecureSkipVerify`); opt-in `reverse_proxy`
  mode for same-machine proxies (explicit config, loopback listener, exact
  host allowlist, configuration-derived scheme/`Secure` cookies, forwarded
  headers never trusted); plain HTTP loopback accepts loopback Host names
  only when proxy mode is off; rc never creates tunnels/exposes itself/DNS.
- **Terminal safety**: pinned session identity (tmux server PID + session ID +
  creation time + name), live revalidation per request/poll/pre-input, exact
  identity share for `rc run`, per-session input mutex, auth gate, transactional
  state mutations, bounded request-id dedupe with fingerprint/conflict, paste via
  stdin `load-buffer` + `paste-buffer -p -r -d` with default tmux sanitization,
  no Enter appended, CR/NUL rejected, multiline only with bracketed paste,
  whitelisted keys, bounded output/body/timeouts, fixed tmux command surface;
  remote input exits tmux copy mode only without an active local selection
  and is refused (`409`) with one.
- **CLI/lifecycle**: `install` (sudo-free, user-local bin, LaunchAgent
  RunAtLoad/KeepAlive/Umask 077/minimal PATH, tmux check), `uninstall [--purge]`
  (fail-closed launchctl verification), `start/stop/restart/status/doctor/daemon`,
  `run [--name] [--detach]` (private env snapshot + `__exec` helper with
  private-dir/owner/mode checks, cwd/env/args preservation, managed session reuse,
  nested-tmux `switch-client`), `discover` (local tmux list with current
  commands and shared status, never auto-sharing), `attach [SESSION]`
  (interactive TTY selection), `attach --pid PID` (ps ancestry; advanced),
  `unshare`, `list` (shared + discoverable sections), `pair [--qr]`
  (optional external `qrencode` QR display), `devices`, `revoke`, `off`, `version`; `RC_DEBUG=1`
  redacted tmux invocation logging.
- **PWA/UI**: mobile-first responsive portrait/landscape (320px+), native
  light/dark, manifest/icons/Home Screen meta, no service worker, selectable
  `<pre>`, copy selection-or-snapshot, compact header + overflow menu
  (Follow/Wrap/font/Copy/Refresh/reading mode/info), Follow on by default
  landing on latest output with deliberate-scroll suspension, jump-to-bottom
  chip, stale chip/dim, per-session drafts/scroll/view prefs in memory,
  Sessions dashboard (current command + recent-activity dot, never a
  completion claim), ordered Send (Paste+Enter with partial-failure
  reporting) beside standalone Paste/Enter, expandable Keys toolbar,
  adjustable font size, separator-clamped soft-wrap display with verbatim
  copied output, accepted/rejected/uncertain feedback (no auto-retry),
  strict CSP/textContent-only.
- **Docs**: README (Quick Start, Mac deps, local usage, Cloudflare Tunnel Quick
  Start, external OpenSSH alternative, security model, advanced config,
  troubleshooting, uninstall, development), PLAN, SECURITY, STATE, Makefile.
- **Removed after review**: integrated SSH reverse-forward supervisor/config/
  CLI/doctor/status/tests; dead types/arrays.

## Repository hygiene / Git history audit

- Tracked files contain no personal domain/email, tunnel UUID, credentials, real
  absolute home paths or machine-specific infrastructure details; examples use
  `rc.example.com`, `YOUR_DOMAIN`, `YOUR_TUNNEL_NAME`, `YOUR_TUNNEL_UUID`,
  `YOUR_SSH_USER@relay.example.com`, `/path/to/...`.
- Local Git history was rewritten and audited immediately before the corrected
  candidate commit with explicit search patterns (including the hyphenated
  username, email, absolute home-directory patterns, UUID and token/key
  patterns) across every reachable commit; the P0 tree has its remote identifier
  removed, generic author/committer `rc maintainers <rc@example.invalid>`, and
  old unreachable objects/reflogs purged. Remote origin remains only in untracked
  `.git/config`; nothing pushed.
- No binaries/logs/coverage/session/Cloudflare credentials/machine configs
  tracked (`.gitignore`: `/rc`, `coverage.out`, `*.test`, `.DS_Store`).

## Verification (exact commands and results at this freeze)

```sh
gofmt -l .                         # clean
go test -count=1 ./...              # PASS (~18.0s; TestResolveSessionNameAndPID skips only if ps unavailable)
go test -count=1 -race ./...        # PASS (~20.0s)
go vet ./...                        # clean
go test -count=1 -coverprofile=/tmp/rc-cover.out ./...
go tool cover -func=/tmp/rc-cover.out | tail -1      # 79.2% statements
go build -trimpath -o /tmp/rc-final . # 11,933,666 bytes, Mach-O arm64
go list -m all                      # rc only
go list -f '{{if not .Standard}}{{.ImportPath}}{{end}}' -deps ./... | sort -u  # rc
# bounded fuzz (each 2s, all PASS):
go test -run='^$' -fuzz='^FuzzValidatePasteText$' -fuzztime=2s .
go test -run='^$' -fuzz='^FuzzSessionID$' -fuzztime=2s .
go test -run='^$' -fuzz='^FuzzValidKey$' -fuzztime=2s .
go test -run='^$' -fuzz='^FuzzParsePublicURL$' -fuzztime=2s .
go test -run='^$' -fuzz='^FuzzDecodeEnv$' -fuzztime=2s .
```

- Regression coverage includes all confirmed review-cycle-1, delta-cycle-2 and
  final-delta-cycle-3 findings: persistence rollback for shares/revoke/Off/
  enrollment/LastSeen, launchd bootout/probe/uninstall/purge preflight/lock-aware
  wait/bounded admin deadlines/purge safety, blocked-flush Stop ordering, bounded
  shutdown/repeated TLS/stalled poll/stale socket, post-revocation SSE, exact
  session identity share, dedupe fingerprints/conflicts/cancellation,
  nested-tmux command execution/env propagation, TLS key perms/TLS 1.3/Origin-
  Host mismatch body, loopback-only HTTP Host policy, trailing JSON, private-dir
  `__exec`, daemon lock lifecycle, post-create tmux cleanup (including
  `MarkManaged` failure), plus prior auth/enrollment/CSRF/injection/XSS/limits/
  TLS/concurrency/store tests and docs audit, plus reverse-proxy matrix
  (config fail-closed cases, public-host accept, unknown-host/spoofed-Origin
  rejection, Secure-cookie semantics, proxy-off rejection) and the tmux
  copy-mode input guard (exit without selection, refusal preserving an
  active selection, server `409`), launchd C-locale tmux format regression
  (minimal-env parsing) and admin error detail. Optional `qrencode` pairing
  display (fake tool + missing-tool hint) and the 10-day default TTL are
  covered by CLI/config tests.
- Manual smoke in isolated env performed earlier; no default session touched.

## Sizes (final delta candidate)

- Source LOC: **7,309** (`6,145` Go non-test + `1,164` frontend HTML/CSS/JS/manifest;
  `wc -l`).
- Test LOC: **6,215**.
- Binary: **11,933,666 bytes** (~11.38 MiB), darwin/arm64, `go build -trimpath`.
- Repository size: measured after final commit and reported in handoff.

## Measured resource usage (post-remediation, isolated tmux, 8-core arm64)

P0 baseline preserved: idle ~11.3 MiB / ~0 CPU; one static SSE client ~15.5 MiB /
~1.2% of one core; initial snapshot ~23 ms; update latency 282–367 ms at 350 ms
poll.

Corrected candidate (authenticated daemon, `/bin/cat` pane 100x30, 350 ms poll,
no tunnel; single run approximate; macOS `ps` 10 ms CPU resolution; rc/tmux
sampled separately):

| Condition | rc CPU | tmux server CPU | rc RSS |
| --- | --- | --- | --- |
| Idle, no SSE clients (4 s) | 0.000 s | — | 14,784 KiB (~14.4 MiB) |
| 1 authenticated SSE client (5 s) | 0.070 s (~1.4% one core) | 0.010 s (~0.2%) | 17,776 KiB (~17.4 MiB) |
| After disconnect, idle (3 s) | 0.000 s | 0.000 s | — |

- tmux server RSS during connected sample ~3,808 KiB; snapshot dedupe 1 event/5 s.
- Initial authenticated SSE snapshot 22.3 ms; update latency (8 samples, 350 ms
  poll) min 281.3 ms / avg 296.1 ms / max 369.9 ms.
- Targets met: near-zero idle CPU, local daemon <25 MiB, bounded memory/CPU,
  zero LLM inference.

## Known limitations / remainders

- Independent Muse/Luna review cycles 1-4 are complete: Muse final **PASS**;
  Luna final **CONDITIONAL PASS** with no release-blocking code defect. Manual
  Mac + Cloudflare Tunnel + iPhone end-to-end acceptance remains the external
  deployment gate; public deployment not approved.
- No WebAuthn/passkeys or built-in QR encoder; persistent HttpOnly cookie
  protected by Safari/phone passcode/biometrics.
- No built-in tunnel supervisor: Cloudflare Tunnel and external OpenSSH services
  are user-managed/external; rc status/doctor do not monitor them. Cloudflare edge
  is trusted for browser TLS termination/plaintext/metadata in that mode; external
  OpenSSH+TLS keeps relay to ciphertext. Loopback HTTPS origin remains the
  default; opt-in `reverse_proxy` mode supports a same-machine loopback
  proxy without local certificates. Relay/DNS/
  certificate/Cloudflare credentials are deployment responsibilities outside repo.
- Local loopback HTTP cookie is not `Secure` (loopback only); remote uses HTTPS.
- Global rate limits can temporarily throttle legitimate users during abuse; no
  per-IP due loopback tunnel source.
- Same-user processes/root trusted; allowlisting is not an OS sandbox; local
  admin boundary is filesystem permissions/flock.
- Failed persistence before the rename returns an error and leaves
  state/streams unchanged (transactional rollback); revocation/share/off must be
  retried if disk fails. A directory-sync failure after a successful rename
  instead commits the visible state (disk and memory agree; only that rename's
  crash durability is uncertain).
- Hard crash can leave one `rc-*` tmux paste buffer or ~/.rc/run/env-* 0600 env
  snapshot until cleanup; machine reboot kills tmux sessions (launchd restarts
  daemon; devices/shares/config persist).
- Snapshot rendering is not a terminal emulator; alternate-screen/TUI scrollback
  limitations; phone-width viewports soft-wrap snapshot lines (Wrap toggle
  restores exact columns) while wider viewports keep exact columns; local input concurrent with remote input is not atomic; uncertain
  lost-response manual retry with a new id can duplicate (UI warns/no auto-retry).
- launchd install macOS-only; Linux daemon/CLI best-effort without systemd helper.
  `govulncheck` unavailable/not installed. No browser automation inside the Go
  suite or `make check`; the optional dev-only `make browser-test` harness
  (Chrome/CDP, python3 stdlib) covers the ANSI renderer, and mobile behavior was
  validated separately with local Chrome/CDP at
  320×568/375×667/390×844, landscape, keyboard-height and desktop viewports
  against isolated fixtures. iOS Safari gestures, software keyboard and
  background/foreground behavior still require manual real-device acceptance.
  Terminal is not an aria-live region by design (avoids noisy announcements).

## Reviewer handoff (ready for manual acceptance)

- Candidate is on local `main`; review artifacts for cycles 1-4 are preserved
  outside the repo under `rc-reviews/`. No push/public deployment.
- Cycle-4 Muse verdict **PASS**; Luna verdict **CONDITIONAL PASS** with no
  release-blocking code defect. F-delta-1 and N-01 were fixed in the final
  test/doc commit; F-delta-2 is an accepted same-user tamper residual documented
  in SECURITY. D-09 in-flight SSE write remains an explicit documented residual,
  not strict no-write-after-return.
- Manual Mac + Cloudflare Tunnel + iPhone/Safari acceptance remains the user's
  final gate; external `cloudflared`/`sshd` are not installed or supervised by
  rc. Post-audit finalization (secret-transport wording, directory sync,
  single-pass ANSI, browser harness, docs) is committed on `main` but NOT tagged
  or published yet; it still needs real-iPhone acceptance and a delta review.
