# rc — State (Release Candidate, post-remediation)

## Current status — native runtime (tmux removed)

- **Branch `main`** (tracks the public `rc-term/rc` remote; the private
  `feat/native-runtime` history is preserved locally): RC no longer uses
  tmux anywhere. Each session is a detached per-session **keeper**
  process owning PTY + child CLI + keeper-side VT emulator + private
  IPC socket; the local client is a disposable raw-passthrough; the
  remote server is disposable and rediscovers keepers
  (`rc run/ls/attach/share/stop`, detach `Ctrl+\`).
- **Legacy transports removed**: the direct IPv6/IPv4 + TLS listeners,
  `rc relay`, `rc ddns`, the PCP client, `rc ca` and `rc net` are gone,
  together with their config fields, setup modes (`rc setup lan`,
  direct-IPv6 setup) and tests. Remote access is exactly one design:
  a Cloudflare Tunnel (rc-managed or owner-run external) carrying E2EE
  ciphertext to the loopback `e2ee_listen` listener, paired 1:1 with
  one enrolled phone. `rc setup` now runs only the E2EE+tunnel path.
- **UX consolidation** (branch `feat/ux-consolidation`): `rc` opens a
  guided dashboard on a TTY; one shared human status model drives
  `rc status` and the dashboard (states derived from live daemon
  facts: tunnel probe readiness, E2EE handshake observations,
  per-session local/remote attach); `rc on` starts the daemon when
  needed and guides pairing; default exposure TTL 24h (finite max
  unchanged); `rc pair` shows QR by default on a TTY; new
  `rc verify` (Level A isolated protocol self-test with synthetic
  canaries, Level B edge/bundle checks, Level C phone-connectivity
  observation — PASS only where actually performed). Local branch
  only: not installed, pushed or tagged; live daemon/keepers and
  the proven ~/.rc setup untouched during development.
- Gates at HEAD: `make check` (fmt/vet/deps/tests/race) green;
  `tools/ansi_browser_test.py` and `tools/e2ee_browser_test.py` PASS.
  Physical iPhone acceptance remains the maintainer's release gate;
  this build is a release candidate until then.
- Migration on a live machine: `make install && rc restart` — running
  keepers and their agents are untouched; old configs carrying removed
  transport keys are migrated transactionally at load (keys dropped,
  backup preserved, https public_url without e2ee_listen reset to the
  loopback default) while truly unknown fields still fail closed;
  re-run `rc setup` to adopt the tunnel+E2EE transport. Live
  production sessions were never disturbed during development.
- Historical branch notes below are preserved as the record of the
  pre-native (tmux backend) era, including the removed experiments.


## Status

- **Security consolidation on local branch `sec/consolidation`** (from
  `audit/whole-system` @ 3597982; baseline preserved, nothing merged,
  pushed, tagged or published): legacy `reverse_proxy` mode removed
  (configs carrying the key fail closed at load); remote listeners
  uniformly require `require_pop=true` + `max_devices=1` + https
  non-loopback URL, `device_ttl_days` ≤ 30; plain HTTP listener unbound
  whenever remote TLS is configured; one exposure gate for direct IPv4/
  IPv6 + `tls_listen` with finite TTL by construction (default 4h, max
  24h), sockets actually closed while off, PoP challenges cleared on
  disable, server-enforced `--read-only` windows (queued writes observe
  transitions); startup reconciliation clamps legacy expiries to 30d and
  revokes all but the newest active device; `LastSeenAt` only after PoP
  verification; persisted `proto_version`/`key_alg` fail-closed with the
  algorithm bound into the enrollment signature and the browser Ed25519
  fallback removed; relay tokens need 32 bytes of material with per-IP
  control auth rate limiting and no non-loopback target override;
  `CGO_ENABLED=0` reproducible build with a zero-module gate in
  `make check`. Independent Ember Max review: no HIGH/CRITICAL; both
  MEDIUMs (gate missed-wakeup race, legacy-state grandfathering) fixed
  with discriminating tests. Gates at consolidation HEAD: `make check`
  and `make browser-test` green (see PLAN.md consolidation section).
  Physical Iliad Fibra + iPhone acceptance remains the release gate.
- **Zero-cost networking on local branch `feat/direct-ipv6-relay`** (stacked on
  `impl/relay-confidentiality`; V1 `main` still preserved, nothing merged,
  pushed, tagged or published): gated `direct_listen` (starts disabled at
  every daemon start; `rc expose on|off`; requires TLS + `require_pop`),
  foreground `rc ddns` (Cloudflare/deSEC/DuckDNS/webhook, stable-address
  selection, change-only updates), opaque signal-and-dial `rc relay`
  (fingerprint-pinned control TLS, HMAC auth, env-only token),
  single-owner `max_devices` with Mac-only `rc pair --replace`, and
  `rc net` diagnostics. Two independent research reviews (Ember Max fresh
  subagent + Neon High via `agy`, no shared conclusions) concurred against
  PCP/NAT-PMP/UPnP auto-mapping and WebRTC hole punching for this shape;
  their one substantive disagreement (IPv6-direct first vs MAP-E IPv4
  inbound first on MAP-E fiber) is covered by supporting both direct
  sub-cases. Review reconciliation: Ember networking review CONDITIONAL
  PASS and Neon networking review BLOCKED on the first implementation; all
  confirmed findings fixed with regression tests (token scrubbing, bounded
  relay reads/caps, IPv6-only bind, splice half-close + shared-activity
  idle so unidirectional SSE survives, real deSEC wire format, strict
  hostname/zone validation, immediate keep-alive/SSE termination on
  `rc expose off` including the accept/register race, multi-device
  `--replace`). A fresh Ember delta review then returned CONDITIONAL PASS
  with two HIGHs (expose-off race, relay half-close through the buffered
  wrapper), both fixed with discriminating tests. The Neon delta closure
  review (CONDITIONAL PASS) independently confirmed the same two HIGHs —
  already fixed by then — plus smaller items (raw tcp4 IPv6-only bind
  check, connector-lifetime stream budget, deSEC zone normalization and
  bulk-endpoint fallback, macOS fail-closed address classification,
  README wording), all applied. No confirmed security blockers remain on
  the branch; home-network and iPhone acceptance are the remaining gates.
  WebAuthn unlock is
  designed in PLAN.md (Phase C2), not implemented. Home-network acceptance
  pending (see final report checklist).
- **Automatic networking + public-listener hardening on local branch
  `feat/auto-net-hardening`** (stacked on `feat/direct-ipv6-relay`; nothing
  merged/pushed/tagged/published): `rc expose on --ttl` server-enforced
  expiry (monotonic + wall-clock sleep backstop), dual-stack
  `direct_listen_v4` behind the same gate with separate public/loopback
  connection budgets, opt-in gate-bound PCP MAP client (`pcp_enabled`,
  persisted nonces, sanity-checked replies, `rc net --pcp` probe; NAT-PMP
  deferred pending probe evidence, UPnP rejected), TLS cert hot-reload for
  operator-run ACME, local private CA (`rc ca`, single-hostname name
  constraints, iOS profile), relay loopback-target/per-IP-pending
  hardening, non-SSE write deadlines, ctx-aware splice, DNS
  evidence-class reporting. Library candidates evaluated with measured
  footprints (CertMagic deferred, tailscale portmapper / go-nat-listener /
  vitalvas/nat-pmp rejected — see PLAN.md). Dual adversarial review
  complete and reconciled at `7c49b9a`: independent Ember review
  (1 HIGH latency/TTL bypass + MEDIUMs) and independent Neon High review
  via `agy` on an isolated copy (6 HIGH labels, several overlapping the
  Ember fixes) were both verified against production code; confirmed
  defects fixed with discriminating regression tests — PCP IPv4 wire
  encoding (`::ffff:0.0.0.0` wildcard), nonce regeneration on corrupt
  files, per-family loop serialization across windows, admin-shutdown
  ordering, CA key validation/constraints, cert-reload rate limits,
  relay target IP pinning, SSE/JSON write deadlines. `make check`
  (vet+test+race) and `make browser-test` green at HEAD. **Feature
  freeze in effect** until home-network (Iliad Fibra) and iPhone
  acceptance — the maintainer probed from tethering only, which is not
  representative; no merge/push/tag/publication without approval.
- **Whole-system audit on local branch `audit/whole-system`** (stacked on
  `feat/auto-net-hardening` @ `046ed37`; nothing merged/pushed/tagged):
  independent research (Ember + Neon High via `agy`) on IP certificates/
  ACME, CertMagic/Caddy, private-CA iOS trust scope and mTLS (all
  deferred/rejected with evidence — see PLAN.md), independent whole-system
  adversarial review (Ember inline + Neon High) reconciled — 3 HIGH
  (revocation starvation behind queued inputs, `rc off` not disabling
  exposure, non-atomic enrollment clearing in `Off`), 6 MEDIUM and 3 LOW
  groups verified against code and fixed with discriminating tests
  (lock ordering, per-IP relay promotion cap + single-lookup pinning,
  listener budget split, pair-replace pending clearing, CA hostname
  requirement, browser auth-state erasure, PCP/DDNS/file-metadata
  hardening) plus dead-wrapper subtraction (`RevokeAll`/`ClearShares`/
  `ConsumeEnrollment`). Footprint vs V1 `main`: Go non-test 6,345→11,038
  LOC, test 6,607→10,611, binary 11.96→12.61 MB, idle RSS ~14.6→14.7 MB,
  FDs 12 both, goroutines 13 idle/flood both (21 after soak cycles),
  PoP sign ~40µs/verify ~58µs, paste→visible median ~49ms isolated,
  stream ~557 KB/s under synthetic flood, 150s soak RSS plateau ~21 MB
  with flat FDs. `make check` + `make browser-test` green at
  `85b10d3` (plus docs). **Freeze remains in effect**; home+iPhone
  acceptance (incl. the iOS CA name-constraint negative test) pending.
- **P0 relay-confidentiality implementation on local branch
  `impl/relay-confidentiality` (V1 `main` baseline preserved; nothing
  merged, pushed, tagged or published):** device-bound proof of possession
  (WebCrypto P-256 key in IndexedDB, server-issued single-use challenges,
  per-request signatures on every `/api/*` read and mutation including the
  live stream, which moved from cookie-only `EventSource` to authenticated
  `fetch` streaming), Ed25519 Mac identity pinned at pair time via the QR
  fragment (`rc pair` prints the fingerprint), fail-closed `require_pop`
  config with no legacy downgrade, and doctor warnings for
  TLS-terminating + `require_pop` and legacy cookie-only devices.
  Adversarial opaque-relay Go test (recording/tampering proxy sees only
  ciphertext in both directions, PoP-signed paste + snapshot read-back) and
  browser-harness PoP scenarios pass (pairing, tampered-fragment abort,
  signed Send, stolen cookie, lost-key vs revoked guidance); full
  `make check` + `make browser-test` green (see Verification). Two
  independent adversarial reviews of the branch were reconciled: Ember
  (CONDITIONAL PASS) and Neon via `agy` (initially BLOCKED — its critical
  decoded-vs-encoded canonical-path breakage of browser input, enrollment
  signature bypasses, identity-loader and doctor gaps were confirmed and
  fixed with regression tests; delta review followed). No merge to `main`
  has happened; merge remains the maintainer's explicit decision.
  **Unverified pending real iPhone:** iOS IndexedDB/WebCrypto key
  persistence and eviction (Safari tab vs Home Screen vs Brave), enlarged
  QR scan, long-lived fetch streaming over sleep/network changes.
  Confidential deployment = opaque TLS to the Mac (`ssh -R` or WireGuard)
  + `require_pop`; Cloudflare Tunnel/`reverse_proxy` modes remain
  explicitly not approved for confidential sessions. Independent dual
  review of this branch is the next gate before any merge decision.
- Feature-frozen release candidate. Independent adversarial reviews (multiple
  cycles, including a final dual review at freeze) and real-device
  Mac + Cloudflare Tunnel + iPhone acceptance are complete. Publication is
  pending the maintainer's explicit approval; nothing is tagged or pushed yet.
- **Post-audit V1 finalization (not yet tagged/published):** enrollment-secret transport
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
  keyboard closed). Real iPhone SE acceptance has since passed.
- **Independent external review cycles (pre-freeze):** two independent
  read-only reviewers examined early candidates in isolated disposable
  clones. Cycle 1 returned CONDITIONAL PASS / BLOCKED; remediation and
  focused delta cycles followed (transactional persistence, fail-closed
  uninstall, bounded shutdown, pinned share identity, dedupe binding,
  listener Host policy, TLS key validation). The final confirmation cycle
  returned PASS / CONDITIONAL PASS with no release-blocking code defect;
  remaining items were accepted same-user residuals documented in
  SECURITY.md. Review artifacts (prompts, logs, reports) live in a local
  review workspace outside the repository and are not tracked.
- **Final dual independent review at feature freeze:** two fresh reviewers
  with no shared conclusions re-audited HEAD `1846367` including isolated
  canary/privacy probes; both CONDITIONAL PASS, no CRITICAL/HIGH findings.
  Confirmed fixes applied on top: qrencode URL via stdin (was argv), SSE
  Cache-Control restored to no-store, snapshot/list re-authentication under
  the auth gate, session names removed from daemon logs, device-ID
  collision regeneration, false-positive metadata-mismatch test corrected,
  lifecycle commands reject extra arguments, expired-device UX no longer
  redirects to the removed plain `/pair` route, and documentation
  reconciled with current behavior.
- Nothing has been pushed or published.
- Existing default tmux sessions were never modified or terminated. All tests and
  reproductions use disposable isolated `TMUX_TMPDIR` servers under `/tmp` with
  `TMUX`/`TMUX_PANE` removed; cleanup kills only isolated servers/directories.

## Consolidated review findings and remediation

| ID | Source | Finding | Status / fix | Regression tests |
| --- | --- | --- | --- | --- |
| F-01 | Reviewer B | `rc uninstall`/`stop` ignored `launchctl bootout` errors; could remove plist/bin/data while daemon/tunnel kept running | Fixed: `bootout` returns sanitized error and verifies unloaded; Install/Stop/Uninstall fail closed; Uninstall waits for socket removal before deleting files | `TestLaunchdBootoutFailureFailsClosed`, `TestLaunchdInstallLifecycleFake` |
| F-02/F-03/F1 | Reviewer A/B | Failed persistence left mutated shares/devices in memory, could resurrect revoked device on restart, and `Off` returned before closing streams | Fixed: transactional store snapshot/commit/rollback for Revoke, RevokeAll, AddShare, RemoveShare, ClearShares; single-save `Store.Off`; failed mutation returns error and leaves memory/disk/streams unchanged (operator retries); successful revoke/Off closes streams | `TestStoreMutationsRollbackOnPersistenceFailure`, `TestRevokePersistenceFailureIsTransactional`, `TestOffPersistenceFailureKeepsConsistentState` |
| F-04/T1 | Reviewer A/B | Queued SSE snapshot could be written after revocation/expiry because `select` chose between ready channels | Fixed: SSE loop prioritizes revoked/expiry/done/context checks, reauthenticates before consuming/writing an event, and checks expiry time before every keepalive/snapshot | `TestSSENoSensitiveSnapshotAfterRevoke`, `TestSSERevocationTerminatesStreamAndInput`, `TestSSEDeviceExpiryClosesStream` |
| F-05 | Reviewer B | `Daemon.Stop` blocked in hub close/tmux poll and flaky `TestDaemonTLS...` (2/10 failures); unbounded wait | Fixed: context-aware `hub.closeContext`/`WebServer.CloseContext`, shared shutdown context, short bounded graceful drain then forced server close, bounded serve wait; tunnel removed (below) | `TestDaemonStopBoundedWithStalledPoll`, `TestDaemonTLSRepeatedShutdown`, repeated TLS test |
| F-06 | Reviewer B | `rc run` obtained pinned session identity then shared by mutable name | Fixed: admin `/admin/share` accepts exact `session_id/name/created/server_pid` and verifies live metadata atomically before sharing; `rc run` sends exact identity; cleanup kills only exact created identity | `TestAdminExactShareIdentity` |
| F-07/F2 | Reviewer A/B | Dedupe key ignored action/session/payload; same ID silently acknowledged different input; cancellation could emit implicit 200 | Fixed: request ID keyed per device and bound to action+session+SHA-256 payload fingerprint; mismatch returns `409`; all dedupe errors write explicit JSON status (`409`/`503`) | `TestInputDedupeAndSerialization`, `TestDedupeErrorStatuses`, `TestRequestDeduper` |
| F-08 | Reviewer B | `rc run` inside an existing tmux client invoked nested `attach-session` with warning | Fixed: `AttachSession` uses `switch-client -t <id>` when `TMUX` is present, else `attach-session`; helper tested | `TestAttachArgsNestedTmux` |
| F-09/F5 | Reviewer A/B | Config/state decoders accepted trailing JSON/text | Fixed: strict second decode requires `io.EOF` for both `config.json` and `state.json` | `TestLoadOrCreateConfig`, `TestStoreStateValidationAndPermissions` |
| F-10/F3 | Reviewer A/B | TLS private key permissions/ownership/symlink not checked despite docs | Fixed: `LoadTLS` requires regular file (no symlink), current-user ownership, no group/world bits; doctor fails via `LoadTLS` | `TestLoadTLSValidation`, `TestDoctorTLSValidation` |
| F4 (Reviewer A) | Reviewer A/B | Plain HTTP listener accepted public Host names; loopback HTTP config could carry non-loopback public hosts | Fixed: HTTP listener accepts loopback Host names only; TLS listener uses allowlist; `ValidateConfig` rejects non-loopback `public_hosts` unless `https` + TLS; host port and bracketed IPv6 normalized | `TestPublicHostNotAcceptedOnPlainHTTP`, `TestHostOriginHelpers`, `TestConfigValidation` |
| F6 (Reviewer A) | Reviewer A | P0 history still contained a personal remote identifier; our prior sanitization claim was inaccurate | Fixed: local history rewritten again with exact sanitization of P0 tree (remote identifier removed), generic author `rc maintainers <rc@example.invalid>`, old objects/reflogs purged; corrected audit uses explicit hyphen/username patterns across every reachable commit | Manual history scan (`git log --all -p`/`git grep` each commit) before push |
| T2 | Reviewer A | Stale-socket unlink/dial race between daemons | Fixed: exclusive non-blocking `flock` on `~/.rc/daemon.lock` held for daemon lifetime; second daemon fails without touching socket; lock released after shutdown | `TestDaemonAdminLifecycle`, stale socket test |
| T3 | Reviewer A | `__exec` accepted `env-*` files in any user-owned directory | Hardened: parent directory must also be private (no group/world bits) and current-user owned; symlink/file mode/owner checks retained; missing owner metadata fails closed | `TestExecHelper` (shared-dir case) |
| T4 | Reviewer A | Minor validation/hardening edges | Fixed: Host port numeric validation, bracketed IPv6 normalization, constant-time token-hash compare, doctor warning for >30-day device TTL; `plistPathEnv` no longer copies full user PATH; unused `apiSessionRef`/`recentRequestIds` removed | `TestHostOriginHelpers`, `TestRenderPlistAndPathEnv`, `TestDoctorTLSValidation` |
| Arch | Reviewer A/B | Integrated SSH tunnel supervisor added lifecycle/supervision/shutdown/attack surface; both reviewers recommended evaluating removal | **Removed** integrated tunnel code/config/CLI/doctor/status/tests (~650+ LOC); Cloudflare Tunnel remains recommended external, OpenSSH alternative documented as external command/LaunchAgent; rc serves only loopback HTTP/HTTPS | Removed obsolete tunnel tests; TLS tests remain |
| Cloudflare origin | Both | Verified loopback HTTPS origin vs authenticated loopback HTTP behind Cloudflare | **Decision: keep mandatory verified HTTPS origin for public HTTPS/Cloudflare.** Plain HTTP fails closed on Origin/scheme validation and never issues Secure/HSTS; HTTP-behind-proxy would need explicit trusted proxy mode/key derivation and adds permanent trust surface; `rc` never trusts forwarded/`Cf-*` headers. Cloudflare edge trust documented; external OpenSSH+TLS documented where relay must not see plaintext. | `TestPublicHostNotAcceptedOnPlainHTTP`, `TestDaemonTLSEnrollmentAndVerification` |

Non-blocking review observations accepted for manual/browser acceptance: no real
browser/Safari automation in the Go suite (static/asset tests + manual checklist),
terminal not an `aria-live` region (avoid noisy screen-reader updates), clipboard
behavior depends on iOS Safari. No unresolved reviewer disagreement remains.

### Delta review findings (cycle 2) and remediation

| ID | Source | Finding | Status / fix | Regression tests |
| --- | --- | --- | --- | --- |
| D-01 | Reviewer B | `launchctl print` operational errors treated as job absent; Stop/Uninstall could proceed while unknown/loaded | Fixed: `launchd.loadState()` classifies only documented not-found markers as absent; all other errors propagate through Install/Start/Stop/Restart/Uninstall/bootout verification | `TestLaunchdPrintErrorFailsClosed`, `TestLaunchdBootoutFailureFailsClosed`, lifecycle test |
| D-02/N3 | Reviewer A/B | `--purge` only lexically blocked few roots; symlinks/`/private/tmp`/cwd broad dirs could be targeted; stale socket UX trap | Fixed: canonicalize paths/symlinks, reject roots/home/cwd ancestors/broad system dirs, require dedicated rc leaf under home or temp roots, reject symlinked data dir, distinguish stale socket when flock free, 6 s wait; docs recovery | `TestSafeRemoveDataDirRefusesUnsafePaths`, `TestWaitForDaemonGoneStaleSocket` |
| D-03 | Reviewer B | Failed enrollment persistence consumed valid pairing code | Fixed: restore enrollment entry and dirty state on failure; code retryable | `TestConsumeEnrollmentRollbackOnPersistenceFailure` |
| D-04 | Reviewer B | Failed throttled LastSeen persistence left memory ahead of disk | Fixed: restore timestamp/dirty flag on save failure | `TestAuthenticateLastSeenRollbackOnPersistenceFailure` |
| D-05/N1 | Reviewer A/B | Unix-socket listen failure leaked daemon flock | Fixed: `cleanup()` on every Start failure path including unix listen | `TestDaemonStartReleasesLockOnUnixListenFailure` |
| D-06 | Reviewer B | Post-create tmux metadata failure/mismatch left created session alive | Fixed: cleanup exact newly created session ID on MarkManaged/metadata/mismatch failures | `TestCreateSessionWithEnvCleansCreatedSessionOnMetadataFailure` |
| D-07 | Reviewer B | Cloudflare quick start did not pin Host header required by Origin validation | Fixed docs: sample includes `httpHostHeader: rc.example.com` (with port note), explicit TLS/Host/Origin validation step; no forwarded-header trust kept | `TestDaemonTLSEnrollmentAndVerification` (Origin/Host mismatch => 403), `TestPublicHostNotAcceptedOnPlainHTTP` |
| D-08 | Reviewer B | README/PLAN claimed automated sshd/cloudflared transport test that was removed | Fixed docs: removed stale claims; explicitly manual external tunnel validation checklist; no in-process supervision/test claimed | Documentation audit; `rg` no stale test claims |
| D-09 | Reviewer A/B | In-flight SSE write can complete after revoke call returns | Accepted/documented residual (at most one pre-revocation snapshot; queued snapshots blocked; no strict write-cancel linearization claimed). See SECURITY/STATE limitations | `TestSSENoSensitiveSnapshotAfterRevoke`, existing revocation/expiry tests |
| D-10 | Reviewer B | Nested tmux only helper-level tested | Improved: `AttachSession` executes fake tmux with/without TMUX and verifies actual `switch-client`/`attach-session` argv/env; real pty/device nested client remains manual acceptance (external); no defect observed | `TestAttachSessionExecutesSwitchClientInTmux`, `TestAttachArgsNestedTmux` |
| N2 | Reviewer A | `Stop` released socket/flock before state flush | Fixed: `store.Flush()` while flock still held, then remove socket/release lock; dedicated blocked-flush test proves lock/socket ownership cannot be released first | `TestDaemonStopFlushesBeforeUnlock`, shutdown tests |
| R1–R7 | Reviewer A/B | Micro-race/residual notes (share removal vs input, `__exec` parent not pinned to RunDir/loader vars, shared connection sem, chmod window, install writes before bootout, dedupe API semantic change) | Evaluated/accepted within documented single-user/same-user trust model; SSE write and share/unshare in-flight exceptions documented; no new feature added | Documented in SECURITY/STATE |


### Final delta review findings (cycle 3) and remediation

| ID | Source | Finding | Status / fix | Regression tests |
| --- | --- | --- | --- | --- |
| F-11 | Reviewer B | `waitForDaemonGone` treated absent admin socket as daemon-gone without checking daemon flock (startup/socket-removal window, `stop`/`uninstall --purge`) | Fixed: lock-aware wait checks `daemonLockHeld(dataDir)` first (no file/dir creation), keeps waiting while held, validates stale socket type/perms/owner fail-closed, fails at deadline; `Uninstall` keeps files/data while lock held | `TestWaitForDaemonGoneStaleSocket`, `TestUninstallPurgePreservesFilesWhileDaemonLockHeld`, `TestWaitForDaemonHelpers` |
| F-12 | Reviewer B | Outer wait deadlines did not bound hanging Unix-socket admin requests (10 s client timeout per attempt) | Fixed: `adminClient.doContext` with per-attempt context derived from remaining outer deadline for `waitForDaemon`; `waitForDaemonGone` uses lock polling with deadline-bounded sleeps | `TestWaitHelpersBoundedWithHangingSocket` |
| F-13/F-final-2 | Reviewer A/B | Unsafe purge target rejected only after LaunchAgent/binary removal (partial uninstall); custom `RC_HOME` restriction undocumented | Fixed: `validatePurgePath` preflight runs before any uninstall removal; `safeRemoveDataDir` uses same validator; purge allowlist/refusal documented in README/SECURITY | `TestUninstallPurgePreflightPreservesInstall`, `TestSafeRemoveDataDirRefusesUnsafePaths` |
| F-14/F-final-3 | Reviewer A/B | PLAN still claimed removed disposable loopback sshd validation; SECURITY stale pending/purge descriptions | Fixed: PLAN separates TLS/mock tests from manual external Cloudflare/OpenSSH checks; SECURITY/STATE aligned; documentation audit test pins no stale sshd/cloudflared test claim | `TestDocsDoNotClaimRemovedSSHIntegration` |
| F-final-1 | Reviewer A | `safeRemoveDataDir` symlink refusal bypass via trailing `/` or `/.` for direct callers (production `RC_HOME` was already cleaned) | Fixed: `validatePurgePath` applies `filepath.Clean` before `Lstat` symlink check; test covers `link`, `link/`, `link/.` and target survival | `TestSafeRemoveDataDirRefusesUnsafePaths` |
| F-final-4 | Reviewer A | Test-strength claims: attach env unasserted, `MarkManaged` failure subcase missing, TLS error body not asserted, N2 ordering untested | Fixed: fake attach logs/asserts `TMUX` propagation; added `MarkManaged`-failure cleanup subcase; TLS 403 tests assert `invalid origin` body; added blocked-flush ordering test | `TestAttachSessionExecutesSwitchClientInTmux`, `TestCreateSessionWithEnvCleansCreatedSessionOnMetadataFailure`, `TestDaemonTLSEnrollmentAndVerification`, `TestDaemonStopFlushesBeforeUnlock` |
| F-delta-1 | Reviewer A cycle 4 | Symlink purge test fixture pointed at `/private/tmp`, so it passed even if Clean-before-Lstat was removed | Fixed: added approved-leaf `rc-victim` fixture behind symlink; verifies refusal for `link`, `link/`, `link/.` and target marker survival | `TestSafeRemoveDataDirRefusesUnsafePaths` |
| F-delta-2 | Reviewer A cycle 4 | Same-user unlink of daemon.lock can hide live daemon from wait helper | Accepted same-user tamper residual (no new boundary vs killing daemon/reading state); documented in SECURITY | Documentation only |
| N-01 | Reviewer B cycle 4 | Hanging-wait timing assertion allowed 1500ms for 150ms outer deadline | Tightened both wait assertions to 750ms; still catches old 1s/10s regressions | `TestWaitHelpersBoundedWithHangingSocket` |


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

- Independent review cycles are complete (final verdicts PASS /
  CONDITIONAL PASS, no release-blocking code defect). Manual Mac + Cloudflare
  Tunnel + iPhone acceptance has passed; publication awaits the maintainer's
  explicit approval and has not happened yet.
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

- Candidate is on local `main`; review artifacts are preserved outside the
  repo in a local (untracked) review workspace. No push/public deployment.
- Pre-freeze confirmation cycle: PASS / CONDITIONAL PASS with no
  release-blocking code defect. The same-user daemon.lock unlink residual
  and the in-flight SSE write are accepted/documented in SECURITY, not
  strict no-write-after-return.
- Manual Mac + Cloudflare Tunnel + iPhone/Safari acceptance remains the user's
  final gate; external `cloudflared`/`sshd` are not installed or supervised by
  rc. Post-audit finalization and the final-review fixes are committed on
  `main` but NOT tagged or published yet; real-iPhone acceptance has passed.

## Native-runtime triple audit follow-up (2026-12-22)

- Branch `feat/native-runtime`: three independent whole-system audits
  (agy helium xhigh, agy neon high, codex astra 6.3) all returned BLOCKED
  with overlapping CRITICAL/HIGH findings. Reports are preserved locally
  under `.work/reviews/native-runtime/` (untracked). Every CRITICAL/HIGH
  claim was re-verified in code before fixing; two claims were partial
  false positives (`opUnsubscribe` does not tear down the socket; bundle
  version publishing is manual via `rc bundle publish` by design).
- Fixes committed locally (no push/install): `7e6d2d0` bundle nonce
  serialization + enroll precedence + verifier relay pinning; `4cfa143`
  E2EE websocket admission/enrollment ordering/liveness hardening;
  `f355dd0` keeper stop-escalation token re-verification, paste refusals,
  VT private-CSI guards, termios Cc constants; `7f98436` strict `--pid`
  resolution, daemon lock-before-load, `--purge` live-keeper guard, local
  client ack pipeline.
- Verification after fixes: `make check` green (fmt/vet/deps, tests,
  full `-race`), `tools/ansi_browser_test.py` PASS,
  `tools/e2ee_browser_test.py` PASS including new relay-hijack and
  re-pair-after-revoke checks. Live unrelated sessions untouched.
- Deferred by decision: speculative performance micro-optimizations and
  structural dead-code removal beyond the confirmed defects (see audit
  reports); physical iPhone acceptance with the new bundle remains the
  release gate.

## Shared remote input (2026-12-23)

- Decision (phone acceptance): remote paste/keys/input are now
  accepted while a local terminal is attached, instead of the
  previous 409 `local terminal attached; remote input refused`
  that forced a detach (`Ctrl+\`) on the Mac before Send from the
  iPhone worked. The keeper still allows at most one local
  controller (local-local steal and resize ownership unchanged);
  local and remote frames serialize on the PTY queue, so
  concurrent typing can interleave at frame granularity.
- Wire compatibility: proto range unchanged (1..1);
  `inputAckRefusedOwned`/`errInputOwned` mapping retained so a
  pre-change keeper still running under proto 1 fails closed with
  409 until its session is restarted.
- Regression coverage: `TestKeeperBackendSharedInputWhileLocalAttached`
  (paste visible in snapshot + key accepted while attached, paste
  still accepted after detach) and the shared-input ack assertion
  in `TestKeeperLifecycleAndOwnership`; both failed against the
  old keeper with the exact reported refusal.
