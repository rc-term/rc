#!/usr/bin/env python3
"""Black-box PTY acceptance gate for the rc onboarding journey.

Permanent CI gate (job `blackbox`): drives the compiled binary
through a real PTY in isolated RC_HOME dirs —
install-equivalent -> rc dashboard -> S guided setup -> N launch ->
detach -> O remote on -> P pairing QR -> V verify -> O off ->
reattach — across fresh, legacy, complete, invalid, missing-dep,
daemon up/down, and RC_HOME-isolation scenarios. Asserts live
state (CLI status/ls, heartbeat progression) at each transition.

Isolation contract: every case runs under a unique temp RC_HOME
with free loopback ports; cleanup uses only the isolated home's
own CLI stop plus exact-PID sweeps verified against live process
cmdlines containing that home. The environment's real daemon
(when present) is PID-checked before/after and must be untouched.

Simulated vs real edge: the public domain (rc.example.com) is
deliberately unresolvable and the tunnel is a fake executable
(case I) — Level B edge acceptance against real Cloudflare and
Level C phone acceptance are PENDING by design and asserted as
explicit FAIL/NOT TESTED lines, never as passes. Run with
--selftest for detector mutation probes (leak/heartbeat/payload)
proving the assertions above can fail.

Usage: RC_BIN=/path/to/rc python3 tools/blackbox_pty_test.py [A B C ...]
Exit code 0 iff every step passes. Receipts (token-redacted) go to
stdout and $RC_BLACKBOX_LOG (default /tmp/rc-blackbox-receipts.txt).
"""
import fcntl, json, os, re, select, struct, subprocess, sys, tempfile, termios, time

BIN = os.environ.get("RC_BIN") or os.path.join(os.getcwd(), "rc")
WORK = tempfile.mkdtemp(prefix="rcbb-work-")
APP = os.path.join(WORK, "app.sh")
LOG_PATH = os.environ.get("RC_BLACKBOX_LOG", "/tmp/rc-blackbox-receipts.txt")
# Symlink-safe receipt creation: refuse to follow a pre-planted
# symlink at the log path instead of truncating its target.
try:
    _log_fd = os.open(LOG_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
except OSError as _e:
    # Closure (NEW receipt): NEVER fall back to a followable
    # open — that would truncate a symlink target. Fail closed.
    raise SystemExit(f"refusing to open receipt log {LOG_PATH}: {_e} "
                     "(planted symlink or unwritable path?)")
LOG = os.fdopen(_log_fd, "w")
LIVE_BEFORE = "?"

def redact(s):
    # Query params (pair links, cookies) and fragment fields
    # (v2 enrollment cap/secret, bare cap=/secret=/mac= in any
    # order) must never reach receipts.
    s = re.sub(r"([?&](?:t|token|secret|capability|cap)=)[^&\s\"']+", r"\1<redacted>", s)
    s = re.sub(r"((?:cap|secret)=)[A-Za-z0-9_.\-]{8,}", r"\1<redacted>", s)
    s = re.sub(r"((?:mac)=)[A-Za-z0-9_.\-]{20,}", r"\1<redacted-mac>", s)
    s = re.sub(r"(capability[\"']?\s*[:=]\s*[\"'])[^\"']+", r"\1<redacted>", s)
    # QR glyph runs (uniform block-character lines) carry the
    # whole enrollment payload: collapse them in excerpts/receipts.
    s = re.sub(r"(?m)^[ \t]*(?:[█▀▄ ]{12,})[ \t]*$", "<QR>", s)
    return s

def emit(s=""):
    s = redact(str(s))
    print(s, flush=True)
    LOG.write(s + "\n"); LOG.flush()

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]|\r")
def clean(b: bytes) -> str:
    return ANSI_RE.sub("", b.decode("utf-8", "replace"))

def free_port() -> int:
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p

def port_busy(port: int) -> bool:
    import socket
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", port))
        s.close()
        return False
    except OSError:
        return True

def live_daemon_pid(real_env):
    _, out = cli(real_env, "status")
    m = re.search(r"Running \(pid (\d+)", out)
    return m.group(1) if m else "?"

class Sess:
    def __init__(self, env, argv=None):
        self.argv = argv or [BIN]
        self.master, slave = os.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
        self.proc = subprocess.Popen(self.argv, stdin=slave, stdout=slave,
                                     stderr=slave, env=env, close_fds=True,
                                     start_new_session=True, cwd=WORK)
        os.close(slave)
        self.buf = b""
        self.alive = True

    def _pump(self, timeout=0.2):
        end = time.time() + timeout
        while time.time() < end:
            r, _, _ = select.select([self.master], [], [], 0.05)
            if not r:
                continue
            try:
                data = os.read(self.master, 65536)
            except OSError:
                break
            if not data:
                break
            self.buf += data

    def text(self):
        return clean(self.buf)

    def mark(self):
        self._pump(0.3)
        return len(self.text())

    def expect(self, pattern, since=0, timeout=12):
        rx = re.compile(pattern)
        deadline = time.time() + timeout
        while time.time() < deadline:
            self._pump(0.25)
            m = rx.search(self.text()[since:])
            if m:
                return True, m.group(0)
            if self.proc.poll() is not None:
                self._pump(0.3)
                m = rx.search(self.text()[since:])
                return (m is not None), (m.group(0) if m else "")
        return False, ""

    def send(self, data, settle=0.35):
        if isinstance(data, str):
            data = data.encode()
        os.write(self.master, data)
        time.sleep(settle)
        self._pump(0.3)

    def wait_exit(self, timeout=8):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                self._pump(0.4)
                return self.proc.returncode
            self._pump(0.25)
        return None

    def kill_child(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill(); self.proc.wait(timeout=5)
        os.close(self.master)

def cli(env, *args, timeout=20):
    r = subprocess.run([BIN, *args], env=env, capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr)

RESULTS = []
def step(case, name, ok, detail=""):
    tag = "PASS" if ok else "FAIL"
    RESULTS.append((case, name, ok))
    emit(f"[{case}] {tag} {name}" + (f" :: {redact(detail)[:300]}" if detail else ""))

def excerpt(sess, since, limit=600):
    t = redact(sess.text()[since:])
    t = re.sub(r"\n{3,}", "\n\n", t).strip()
    return t[-limit:]

def make_env(home, path=None):
    env = dict(os.environ)
    env["RC_HOME"] = home
    env["TERM"] = "xterm-256color"
    if path is not None:
        env["PATH"] = path
    return env

def new_home(name):
    import tempfile
    d = tempfile.mkdtemp(prefix=f"rcbb-{name}-", dir="/tmp")
    os.chmod(d, 0o700)
    return d

def write_cfg(home, cfg):
    with open(os.path.join(home, "config.json"), "w") as f:
        json.dump(cfg, f, indent=2)
    os.chmod(os.path.join(home, "config.json"), 0o600)

def legacy_cfg(listen, e2ee_listen=None, public="http://127.0.0.1:8787"):
    cfg = {"listen": listen, "public_url": public, "require_pop": True,
           "max_devices": 1, "poll_interval": "350ms", "max_lines": 2000,
           "max_bytes": 262144, "max_clients": 8, "device_ttl_days": 10,
           "max_connections": 64}
    if e2ee_listen:
        cfg["e2ee_listen"] = e2ee_listen
    return cfg

CUR_CASE = "cleanup"
def cleanup_home(env, home):
    # Stop only the isolated daemon (bare `rc stop` with isolated RC_HOME),
    # then confirm it is gone. Never signals by name/pid from metadata.
    # Both the stop exit code AND the daemon-down state are asserted
    # steps: a leaked isolated daemon FAILS the gate (false-PASS fix #4).
    # The exact pre-stop daemon PID must also be DEAD afterwards —
    # socket-down alone hid a zombie-daemon leak (closure NEW-shutdown).
    pre_pid = None
    try:
        _, st_out = cli(env, "status", timeout=10)
        m = re.search(r"Running \(pid (\d+)", st_out)
        if m:
            pre_pid = int(m.group(1))
    except Exception:
        pass
    try:
        code, out = cli(env, "stop", timeout=15)
        # Exit 0, or the explicit not-running refusal when the
        # case never started a daemon — the invariant asserted
        # below is daemon-down either way.
        step(CUR_CASE, f"cleanup: isolated rc stop (exit={code})",
             code == 0 or "not running" in out,
             redact(out).strip().splitlines()[0] if out.strip() else "")
    except Exception as e:
        step(CUR_CASE, f"cleanup: isolated rc stop raised {e}", False)
    time.sleep(0.8)
    down = daemon_is_down(env)
    step(CUR_CASE, f"cleanup: isolated daemon confirmed down", down)
    if pre_pid is not None:
        step(CUR_CASE, "cleanup: pre-stop daemon PROCESS is dead (no zombie leak)",
             wait_pid_dead(pre_pid, timeout=8), f"pid={pre_pid}")

DASH = r"Self-hosted remote terminal"
KEYS = r"\[A\]ttach \[N\]ew \[P\]air \[V\]erify"

def open_dashboard(case, env):
    s = Sess(env)
    ok, _ = s.expect(DASH, timeout=15)
    step(case, "rc opens dashboard", ok, excerpt(s, 0, 200).replace("\n", " | ")[:200])
    return s

def do_setup(case, env, sess, url=None, mode=None, create_offer=None, expect_prompt=True):
    """Press S; if expect_prompt, answer guided prompts."""
    m = sess.mark()
    sess.send("s")
    if expect_prompt:
        ok, _ = sess.expect(r"Public URL", since=m, timeout=15)
        step(case, "S shows guided Public URL prompt", ok,
             excerpt(sess, m, 300).replace("\n", " | ")[:300])
        if not ok:
            return False
        if url:
            sess.send(url + "\r")
        ok, _ = sess.expect(r"Tunnel mode \(managed/external\)", since=m, timeout=6)
        if ok:
            step(case, "S shows tunnel-mode prompt", ok)
            if mode:
                sess.send(mode + "\r")
        else:
            # Existing config may preset the mode (migration);
            # accept the no-prompt path if setup then completes.
            step(case, "tunnel mode preset by existing config — no prompt (completion checked next)", True,
                 excerpt(sess, m, 300).replace("\n", " | ")[:300])
        if create_offer is not None:
            okc, _ = sess.expect(r"Create and configure the Cloudflare Tunnel now", since=m, timeout=10)
            step(case, "S offers guided tunnel creation (managed)", okc)
            sess.send(create_offer + "\r")
    ok, _ = sess.expect(r"setup complete — remote access is still OFF", since=m, timeout=25)
    step(case, "setup ends back on dashboard with completion msg", ok,
         excerpt(sess, m, 4000).replace("\n", " | ")[:4000])
    alive = sess.proc.poll() is None
    step(case, "dashboard process still alive after setup", alive)
    return ok and alive

def do_new_app(case, sess):
    m = sess.mark()
    sess.send("n")
    ok, _ = sess.expect(r"New session app", since=m, timeout=10)
    step(case, "N prompt shown", ok)
    sess.send(APP + "\r", settle=0.5)
    ok, _ = sess.expect(r"APP-READY", since=m, timeout=20)
    step(case, "app launched via N, APP-READY seen", ok, excerpt(sess, m, 300).replace("\n", " | ")[:300])
    if ok:
        sess.send("hello-journey\n", settle=0.5)
        ok2, _ = sess.expect(r"ECHO: hello-journey", since=m, timeout=10)
        step(case, "app echoes input (pty passthrough)", ok2)
        ok3, _ = sess.expect(r"HEARTBEAT \d+", since=m, timeout=10)
        step(case, "app heartbeat output flowing", ok3)
    return ok

def detach(case, sess):
    m = sess.mark()
    sess.send(b"\x1c", settle=0.5)
    rc = sess.wait_exit(timeout=10)
    # Exact exit code: a crashing client (nonzero/signal) must
    # FAIL, never pass as "detached" (false-PASS fix #1).
    step(case, f"Ctrl+\\ detaches (client exits 0, code={rc})", rc == 0,
         excerpt(sess, m, 250).replace("\n", " | ")[:250])
    sess.kill_child()
    return rc == 0

def last_heartbeat(sess, since=0):
    nums = [int(x) for x in re.findall(r"HEARTBEAT (\d+)", sess.text()[since:])]
    return max(nums) if nums else 0

def heartbeat_advanced(text, min_beat):
    """Pure advancement predicate (mutation-testable): the
    observed counter must EXCEED the pre-detach maximum."""
    vals = [int(x) for x in re.findall(r"HEARTBEAT (\d+)", text)]
    return bool(vals) and max(vals) > min_beat

def daemon_is_down(env):
    code, out = cli(env, "status", timeout=10)
    # cmdStatus exits 1 with an explicit down/unreachable line
    # when the daemon is absent; exit 0 means UP. Require both
    # the code and the marker (closure L03: code was ignored).
    return (code == 1 and "Running (pid" not in out
            and ("daemon not running" in out or "daemon unreachable" in out
                 or "daemon not responding" in out))

def press_o(case, sess, env, expect_on=True):
    m = sess.mark()
    sess.send("o", settle=0.8)
    if expect_on:
        ok, hit = sess.expect(r"remote ON — auto-off|REMOTE ON", since=m, timeout=20)
        step(case, "O turns remote ON (dashboard)", ok, hit)
    else:
        ok, hit = sess.expect(r"remote OFF|REMOTE OFF|access off", since=m, timeout=20)
        step(case, "O turns remote OFF (dashboard)", ok, hit)
    code, out = cli(env, "status")
    st = "remote ON" if "remote ON" in out else ("remote OFF" if "remote OFF" in out else "?")
    want = "remote ON" if expect_on else "remote OFF"
    step(case, f"CLI status (exit 0) confirms {want}", code == 0 and st == want,
         out.splitlines()[0] if out.splitlines() else "")
    return ok

def validate_pair_payload(text):
    """Validate the enrollment payload printed/QR'd by `rc pair`
    (false-PASS fix #5): a v2 fragment URL must be present with
    role=enroll, future expiry, the configured relay, a
    32-byte Mac key, and non-trivial cap/secret. Returns
    (ok, reason). The QR glyph block itself is checked
    structurally (row count/width) by the caller."""
    m = re.search(r"https://rc-term\.github\.io/rc/#v=2&[^\s\"']+", text)
    if not m:
        return False, "no v2 pair URL on the OFFICIAL verifier host on screen"
    url = m.group(0)
    frag = url.split("#", 1)[1]
    from urllib.parse import unquote
    q = {}
    for kv in frag.split("&"):
        if "=" in kv:
            k, v = kv.split("=", 1)
            q[k] = unquote(v)
    if q.get("v") != "2" or q.get("role") != "enroll":
        return False, f"fragment v/role wrong: v={q.get('v')} role={q.get('role')}"
    if q.get("relay") != "https://rc.example.com":
        return False, f"relay wrong: {q.get('relay')}"
    for _f in ("cap", "secret"):
        _v = q.get(_f, "")
        if len(_v) != 43 or not re.fullmatch(r"[A-Za-z0-9_\-]+", _v):
            return False, f"{_f} malformed (want 43-char base64url token)"
    mac = q.get("mac", "")
    try:
        import base64 as _b64
        raw = _b64.urlsafe_b64decode(mac + "=" * (-len(mac) % 4))
    except Exception:
        return False, "mac key not base64url"
    if len(raw) != 32:
        return False, f"mac key {len(raw)} bytes, want 32"
    # Note: expiry is NOT a fragment field (enrollment TTL is
    # server-side, 10 min; the screen prints the expiry time).
    if "min" not in q:
        return False, "min bundle floor missing"
    try:
        _minv = int(q["min"])
    except ValueError:
        return False, "min not an integer"
    if _minv < 1:
        return False, f"min floor {_minv} < 1 (rollback protection absent)"
    return True, "payload ok"

def do_pair(case, sess, env=None):
    m = sess.mark()
    sess.send("p", settle=0.8)
    ok, _ = sess.expect(r"pairing|expires|rc\.example\.com", since=m, timeout=20)
    step(case, "P shows pairing screen (QR/link)", ok,
         excerpt(sess, m, 350).replace("\n", " | ")[:350])
    text = sess.text()[m:]
    pok, why = validate_pair_payload(text)
    step(case, "pair payload validates (v2 fragment: enroll/relay/mac/exp/min)", pok, why)
    # QR rendering needs the optional qrencode binary in the
    # SESSION's PATH (case F deliberately removes it). When
    # absent, the printed-URL payload validation above is the
    # gate and the QR steps say so explicitly — never silent.
    import shutil
    path_env = (env or {}).get("PATH", os.environ.get("PATH", ""))
    has_qrencode = shutil.which("qrencode", path=path_env) is not None
    qr_rows = [l for l in text.splitlines() if re.fullmatch(r"[ \t]*[█▀▄ ]{10,}[ \t]*", l)]
    if has_qrencode:
        step(case, f"QR glyph block rendered ({len(qr_rows)} rows)", len(qr_rows) >= 15)
        dok, dwhy = qr_decode_check(text)
        step(case, "QR glyphs decode (zbarimg) to the validated payload", dok, dwhy)
    else:
        step(case, "QR glyph block (qrencode absent from case PATH — URL payload validated above)",
             True, "install qrencode (brew/apt) for the scannable QR")
    # Pair full-screen waits for a keypress to return.
    sess.send(" ", settle=0.6)
    ok2, _ = sess.expect(KEYS, since=m, timeout=15)
    step(case, "P returns to dashboard on keypress", ok2)
    return ok and pok and ok2

def _glyphs_to_png(text):
    """Reconstruct the QR bitmap from terminal half-block rows
    (█=both, ▀=top, ▄=bottom, space=none; two module rows per
    terminal row) and encode a PNG via stdlib zlib."""
    import zlib
    rows = [l for l in text.splitlines() if re.fullmatch(r"[ \t]*[█▀▄ ]{10,}[ \t]*", l)]
    # Strip the common leading-space quiet zone prefix per row.
    rows = [l.rstrip() for l in rows]
    if not rows:
        return None
    width = max(len(l) for l in rows)
    pix = []
    for l in rows:
        top, bot = [], []
        for ch in l.ljust(width):
            # qrencode -t utf8 renders LIGHT modules as blocks and
            # dark modules as spaces (the quiet zone is solid
            # blocks in terminal capture). Mapping must preserve
            # that: block = white pixel, space = black pixel.
            # The previous inverted mapping produced a valid image
            # only for invert-tolerant decoders (zxing); zbarimg
            # (CI) refuses inverted codes outright.
            if ch == "█":
                top.append(255); bot.append(255)
            elif ch == "▀":
                top.append(255); bot.append(0)
            elif ch == "▄":
                top.append(0); bot.append(255)
            else:
                top.append(0); bot.append(0)
        pix.append(top); pix.append(bot)
    # Scale x3 for decoder friendliness.
    scaled = []
    for r in pix:
        big = []
        for v in r:
            big.extend([v] * 3)
        for _ in range(3):
            scaled.append(big)
    h = len(scaled); w = len(scaled[0]) if scaled else 0
    # Quiet-zone frame (4 modules at the x3 scale): never rely on
    # capture trimming preserving qrencode's own margin.
    fb = 12
    frow = [255] * (w + 2 * fb)
    scaled = ([list(frow) for _ in range(fb)] +
              [[255] * fb + r + [255] * fb for r in scaled] +
              [list(frow) for _ in range(fb)])
    h = len(scaled); w = len(scaled[0]) if scaled else 0
    raw = b"".join(b"\x00" + bytes(r) for r in scaled)
    def chunk(typ, data):
        c = typ + data
        return struct.pack(">I", len(data)) + c + struct.pack(">I", zlib.crc32(c) & 0xffffffff)
    png = b"\x89PNG\r\n\x1a\n"
    png += chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(raw))
    png += chunk(b"IEND", b"")
    return png

def qr_decode_check(text):
    """Decode the on-screen QR with zbarimg when available (CI
    installs zbar-tools). Absent tool = explicit skip note, NOT
    a silent pass of a wrong QR: the printed-URL payload
    validation remains the portable gate and runs regardless."""
    import shutil, subprocess
    z = shutil.which("zbarimg")
    if not z:
        return True, "SKIPPED: zbarimg unavailable (install zbar-tools); printed-URL payload validation applied"
    png = _glyphs_to_png(text)
    if png is None:
        return False, "no QR glyph rows to decode"
    p = os.path.join(WORK, "pair-qr.png")
    with open(p, "wb") as f:
        f.write(png)
    try:
        r = subprocess.run([z, "-q", "--raw", p], capture_output=True, text=True, timeout=15)
    except Exception as e:
        return False, f"zbarimg failed to run: {e}"
    decoded = r.stdout.strip()
    if r.returncode != 0:
        return False, f"zbarimg exit {r.returncode} (decode failed): {r.stderr.strip()[:200]}"
    if not decoded:
        return False, "zbarimg decoded nothing from glyphs"
    ok, why = validate_pair_payload(decoded)
    if not ok:
        return False, f"decoded payload validation: {why}"
    # The QR must encode EXACTLY the printed URL (closure L03:
    # a payload-valid but DIFFERENT decoded URL is a failure —
    # the operator scans the QR, not the printed text).
    pm = re.search(r"https://rc-term\.github\.io/rc/#v=2&[^\s\"']+", text)
    if not pm:
        return False, "no printed official URL to compare QR against"
    if decoded != pm.group(0):
        return False, "QR decoded URL differs from printed URL"
    return True, "decoded payload validation: payload ok; QR == printed URL"

def do_verify(case, sess):
    """Assert EVERY applicable level explicitly (false-PASS fix
    #6). In isolated cases the public domain is intentionally
    unresolvable (simulated edge, no real Cloudflare): Level B's
    tunnel-endpoint check must be present AND FAIL for that
    reason — present-but-not-PASS is the expected, recorded
    state, distinct from a real edge acceptance (PENDING)."""
    m = sess.mark()
    sess.send("v", settle=0.8)
    ok, _ = sess.expect(r"RC Security Verification", since=m, timeout=15)
    step(case, "V opens verification report", ok)
    ok2, _ = sess.expect(r"Ingress-boundary canary \(tap\).*PASS", since=m, timeout=30)
    step(case, "Level A tap PASS line", ok2)
    ok3, _ = sess.expect(r"Result:", since=m, timeout=20)
    step(case, "verify report completes (Result line)", ok3,
         excerpt(sess, m, 700).replace("\n", " | ")[:700])
    text = sess.text()[m:]
    # Closure L03: a report containing Signature FAIL / Result
    # FAIL must NOT pass. Absence of FAIL verdicts is asserted
    # explicitly (the isolated-edge Level B FAIL below is the
    # one expected FAIL line).
    other_lines = [l for l in text.splitlines() if "Tunnel endpoint (public URL)" not in l]
    no_fail = not any(re.search(r"\bFAIL\b", l) for l in other_lines)
    step(case, "verify report: no FAIL outside expected Level B line", no_fail,
         re.search(r"Result:[^\n]*", text).group(0) if re.search(r"Result:[^\n]*", text) else "")
    okb, _ = sess.expect(r"Tunnel endpoint \(public URL\).*FAIL", since=m, timeout=5)
    step(case, "Level B tunnel endpoint present+FAIL (simulated edge: fake DNS by design)", okb)
    okb2, _ = sess.expect(r"RC <-> cloudflared boundary canary.*NOT TESTED", since=m, timeout=5)
    step(case, "Level B boundary tap present+NOT TESTED (needs real tunnel tap)", okb2)
    okc, _ = sess.expect(r"Physical iPhone E2EE channel.*NOT TESTED", since=m, timeout=5)
    step(case, "Level C present+NOT TESTED (no phone in harness)", okc)
    sess.send(" ", settle=0.6)
    ok4, _ = sess.expect(KEYS, since=m, timeout=15)
    step(case, "V returns to dashboard on keypress", ok4)
    return ok and ok2 and ok3 and no_fail and okb and okb2 and okc and ok4

def reattach_and_check(case, env, min_beat):
    """Respawn dashboard, attach first session (Enter), prove heartbeat advanced."""
    s = open_dashboard(case, env)
    m = s.mark()
    s.send("\r", settle=0.8)
    ok, _ = s.expect(r"HEARTBEAT (\d+)", since=m, timeout=20)
    mx = 0
    mm = re.search(r"HEARTBEAT (\d+)", s.text()[m:])
    if mm:
        mx = int(mm.group(1))
    # Wait for a later heartbeat beyond the pre-detach counter.
    deadline = time.time() + 15
    advanced = heartbeat_advanced(s.text()[m:], min_beat)
    while time.time() < deadline and not advanced:
        s._pump(0.4)
        advanced = heartbeat_advanced(s.text()[m:], min_beat)
    vals = [int(x) for x in re.findall(r"HEARTBEAT (\d+)", s.text()[m:])]
    if vals:
        mx = max(vals)
    step(case, f"reattach: heartbeat advanced past {min_beat} (now {mx})", advanced)
    detach(case, s)
    return advanced

def quit_dashboard(case, sess):
    if sess.proc.poll() is not None:
        rc = sess.proc.returncode
        step(case, f"dashboard already exited (code={rc})", rc == 0)
        sess.kill_child(); return
    sess.send("q", settle=0.5)
    rc = sess.wait_exit(timeout=8)
    step(case, f"Q quits dashboard cleanly (exit 0, code={rc})", rc == 0)
    sess.kill_child()

def assert_saved_config(case, home, expect):
    """Read back the persisted config and assert exact values
    (false-PASS fix #9: setup exit 0 with wrong values must fail)."""
    try:
        cfg = json.load(open(os.path.join(home, "config.json")))
    except Exception as e:
        step(case, "saved config readable", False, str(e))
        return False
    ok = True
    for k, want in expect.items():
        got = cfg.get(k)
        good = bool(got) if want is None else got == want
        ok = ok and good
        step(case, f"saved config {k} == {want!r}", good, f"got {got!r}")
    return ok

def ls_text(env):
    code, out = cli(env, "ls")
    return redact(out).strip().splitlines()[0] if out.strip() else f"(ls exit {code})"

def ls_has_session(case, env):
    """Assert `rc ls` exit 0 AND a session row is actually listed
    (false-PASS fix #3: header-only output must not count)."""
    code, out = cli(env, "ls")
    rows = [l for l in out.splitlines() if "app.sh" in l]
    step(case, f"rc ls lists the session (exit={code})", code == 0 and len(rows) >= 1,
         redact(out).strip().replace("\n", " | ")[:300])
    return code == 0 and len(rows) >= 1

def sweep_home(home):
    """Terminate leftover isolated keepers/apps whose live cmdline contains
    this case's unique home path (exact PID + cmdline verification)."""
    out = subprocess.run(["ps", "-axo", "pid,ppid,args"], capture_output=True, text=True).stdout
    rows = []
    for line in out.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[0].isdigit():
            rows.append((int(parts[0]), int(parts[1]), parts[2]))
    keepers = [p for p, pp, a in rows if home in a and "app.sh" not in a]
    victims = set(keepers)
    frontier = set(keepers)
    while frontier:
        nxt = {p for p, pp, a in rows if pp in frontier and p not in victims}
        victims |= nxt
        frontier = nxt
    for pid in sorted(victims):
        try:
            os.kill(pid, 15)
            emit(f"sweep: SIGTERM exact pid {pid} (cmdline verified under {home})")
        except ProcessLookupError:
            pass
    # Keepers escalate stop gracefully; poll briefly before
    # declaring survivors (a slow exit is not a leak).
    survivors = []
    deadline = time.time() + 10
    while time.time() < deadline:
        survivors = []
        out = subprocess.run(["ps", "-axo", "pid,args"], capture_output=True, text=True).stdout
        for line in out.splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2 and parts[0].isdigit() and home in parts[1] and "app.sh" not in parts[1]:
                survivors.append(int(parts[0]))
        if not survivors:
            break
        time.sleep(0.5)
    step(CUR_CASE, "sweep: no isolated processes survive cleanup", not survivors,
         f"survivors={survivors}")
    return not survivors

def case_AB_local_only(case, home, env, seed_fn):
    seed_fn()
    s = open_dashboard(case, env)
    if not do_setup(case, env, s, url="https://rc.example.com", mode="external"):
        s.kill_child(); return
    if not do_new_app(case, s):
        s.kill_child(); return
    beat = last_heartbeat(s)
    detach(case, s)
    ls_has_session(case, env)  # asserted, not just emitted
    s = open_dashboard(case, env)
    if port_busy(8787):
        # Default ports owned by the environment's real daemon
        # (owner machine): isolated daemon cannot bind them.
        # Product-correct behavior = dashboard survives with an
        # error, exposure stays OFF. (In CI, where 8787 is free,
        # the else branch exercises O on/off instead.)
        m = s.mark()
        s.send("o", settle=0.8)
        # Specific reason: port bind conflict (default 8787 owned
        # by the environment's real daemon) — a generic error or
        # wrong-reason failure must FAIL this branch locally.
        okb, hit = s.expect(r"address already in use|bind.*in use|8787.*in use", since=m, timeout=20)
        alive = s.proc.poll() is None
        code, out = cli(env, "status")
        step(case, "O with 8787 owned by live daemon: bind conflict named, dashboard survives, remote stays OFF (environmental)",
             okb and alive and "remote ON" not in out,
             (hit or excerpt(s, m, 300)).replace("\n", " | ")[:300])
    else:
        press_o(case, s, env, expect_on=True)
        press_o(case, s, env, expect_on=False)
    quit_dashboard(case, s)

def case_full_journey(case, home, env, seed_fn, guided=True):
    seed_fn()
    s = open_dashboard(case, env)
    if guided:
        if not do_setup(case, env, s, url="https://rc.example.com", mode="external"):
            s.kill_child(); return
        assert_saved_config(case, home, {
            "public_url": "https://rc.example.com",
            "verifier_url": "https://rc-term.github.io/rc",
            "tunnel_mode": "external",
            "max_devices": 1,
            "require_pop": True,
            "e2ee_listen": None,
        })
    else:
        if not do_setup(case, env, s, expect_prompt=False):
            s.kill_child(); return
    if not do_new_app(case, s):
        s.kill_child(); return
    beat = last_heartbeat(s)
    detach(case, s)
    ls_has_session(case, env)  # asserted, not just emitted
    s = open_dashboard(case, env)
    press_o(case, s, env, expect_on=True)
    do_pair(case, s, env)
    do_verify(case, s)
    press_o(case, s, env, expect_on=False)
    ls_has_session(case, env)  # session survives rc off
    quit_dashboard(case, s)
    reattach_and_check(case, env, beat)

def complete_cfg(listen, e2ee, mode="external", **over):
    cfg = {"listen": listen, "e2ee_listen": e2ee,
           "public_url": "https://rc.example.com",
           "verifier_url": "https://rc-term.github.io/rc",
           "tunnel_mode": mode, "require_pop": True, "max_devices": 1,
           "poll_interval": "350ms", "max_lines": 2000, "max_bytes": 262144,
           "max_clients": 8, "device_ttl_days": 10, "max_connections": 64}
    cfg.update(over)
    return cfg

def write_tunnel_yml(home, e2ee_listen):
    """Write a validator-acceptable managed cloudflared.yml (0600)
    plus a dummy credentials file, under the case home."""
    creds = os.path.join(home, "credentials.json")
    with open(creds, "w") as f:
        f.write('{"AccountTag":"fake","TunnelID":"00000000-0000-0000-0000-000000000001","TunnelSecret":"ZmFrZQ=="}\n')
    os.chmod(creds, 0o600)
    yml_path = os.path.join(home, "cloudflared.yml")
    with open(yml_path, "w") as f:
        f.write("tunnel: 00000000-0000-0000-0000-000000000001\n")
        f.write(f"credentials-file: {creds}\n")
        f.write("ingress:\n")
        f.write("  - hostname: rc.example.com\n")
        f.write(f"    service: http://{e2ee_listen}\n")
        f.write("  - service: http_status:404\n")
    os.chmod(yml_path, 0o600)
    return yml_path

FAKE_CF = """#!/bin/sh
echo "$@" >> "$RC_HOME/cloudflared-calls.log"
if [ "$CF_FAKE_FAIL" = "1" ]; then
  echo "ERR fake cloudflared deliberately failing" >&2
  exit 3
fi
echo $$ > "$RC_HOME/cloudflared.pid"
trap 'exit 0' TERM INT
while :; do sleep 1; done
"""

def make_fake_cloudflared(home):
    d = os.path.join(home, "fakebin")
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, "cloudflared")
    with open(p, "w") as f:
        f.write(FAKE_CF)
    os.chmod(p, 0o755)
    return d

def fake_pid(home):
    try:
        return int(open(os.path.join(home, "cloudflared.pid")).read().strip())
    except Exception:
        return None

def pid_alive(pid):
    if not pid:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False

def wait_pid_dead(pid, timeout=8):
    end = time.time() + timeout
    while time.time() < end:
        if not pid_alive(pid):
            return True
        time.sleep(0.25)
    return not pid_alive(pid)

def run_mutations(real_env):
    """Detector self-tests (Phase 4): each probe feeds a
    deliberately broken invariant and asserts the corresponding
    harness detector FAILS it. If a probe's detector does not
    fire, the mutation step FAILS — proving the gate can go red."""
    global CUR_CASE
    CUR_CASE = "MUT-selftest"
    case = CUR_CASE
    # M1: frozen heartbeat must NOT count as advancement.
    step(case, "mutation heartbeat-frozen detected (no advancement)",
         heartbeat_advanced("HEARTBEAT 7\nHEARTBEAT 7\n", 7) is False)
    step(case, "mutation heartbeat-advanced sanity (detector can pass)",
         heartbeat_advanced("HEARTBEAT 7\nHEARTBEAT 8\n", 7) is True)
    # M2: wrong-relay / short-mac pair payloads must be rejected.
    good_mac = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    good = ("https://rc-term.github.io/rc/#v=2&role=enroll&cap=" + "c" * 43 +
            "&secret=" + "s" * 43 + "&mac=" + good_mac +
            "&relay=https://rc.example.com&min=1&exp=" + str(int(time.time()) + 600))
    step(case, "mutation pair-payload good synthetic accepted",
         validate_pair_payload(good)[0] is True)
    bad_relay = good.replace("https://rc.example.com", "https://evil.example.com")
    step(case, "mutation pair-payload wrong relay detected",
         validate_pair_payload(bad_relay)[0] is False)
    bad_mac = good.replace(good_mac, "AAAA")
    step(case, "mutation pair-payload short mac detected",
         validate_pair_payload(bad_mac)[0] is False)
    step(case, "mutation pair-payload missing min detected",
         validate_pair_payload(good.replace("&min=1", ""))[0] is False)
    step(case, "mutation pair-payload short cap detected",
         validate_pair_payload(good.replace("c" * 43, "c" * 40))[0] is False)
    step(case, "mutation pair-payload zero min detected",
         validate_pair_payload(good.replace("&min=1", "&min=0"))[0] is False)
    step(case, "mutation pair-payload non-official host detected",
         validate_pair_payload(good.replace("rc-term.github.io", "evil.example.com"))[0] is False)
    step(case, "mutation do_verify FAIL-line detection sanity",
         bool(re.search(r"\bFAIL\b", "Signed application bundle FAIL")) and
         not re.search(r"\bFAIL\b", "E2EE NOT VERIFIED (see failures)"))
    # M3: redaction must strip cap/secret/mac values and QR runs.
    sample = ("url cap=" + "c" * 40 + " secret=" + "s" * 40 +
              " mac=" + "A" * 43 + "\n" + "█" * 30)
    red = redact(sample)
    step(case, "mutation receipt-redaction strips secrets+QR",
         ("c" * 40) not in red and ("s" * 40) not in red and "<QR>" in red)
    # M4: a leaked isolated daemon must be DETECTED by the same
    # daemon_is_down check cleanup relies on; then really clean up.
    home = new_home("MUT")
    env = make_env(home)
    la, le = f"127.0.0.1:{free_port()}", f"127.0.0.1:{free_port()}"
    write_cfg(home, complete_cfg(la, le))
    s = open_dashboard(case, env)
    press_o(case, s, env, expect_on=True)
    leaked_detected = daemon_is_down(env) is False
    step(case, "mutation leaked-daemon detected by cleanup check", leaked_detected)
    quit_dashboard(case, s)
    cleanup_home(env, home); sweep_home(home)
    step(case, "mutation probe cleaned up for real", daemon_is_down(env))

def run_case(name, fn):
    global CUR_CASE
    CUR_CASE = name
    emit(f"\n===== CASE {name} =====")
    try:
        fn()
    except Exception as e:
        import traceback
        emit(f"[{name}] EXCEPTION {e}\n{traceback.format_exc()[-1500:]}")
        RESULTS.append((name, f"exception: {e}", False))
    emit(f"===== END CASE {name} =====")

def main():
    only = set(sys.argv[1:])
    with open(APP, "w") as f:
        f.write('#!/bin/sh\necho APP-READY\ni=0\nwhile :; do i=$((i+1)); echo "HEARTBEAT $i"; sleep 1; done &\nwhile IFS= read -r line; do echo "ECHO: $line"; done\n')
    os.chmod(APP, 0o755)
    assert os.path.exists(BIN), BIN
    real_env = {k: v for k, v in os.environ.items() if k != "RC_HOME"}
    global LIVE_BEFORE
    LIVE_BEFORE = live_daemon_pid(real_env)
    live_pid = LIVE_BEFORE
    emit(f"live daemon pid before: {live_pid}")

    if "--selftest" in sys.argv:
        run_mutations(real_env)
        only = {"__mutations_only__"}

    def want(c):
        return not only or c in only

    if want("A"):
        def fa():
            home = new_home("A"); env = make_env(home)
            case_AB_local_only("A-fresh", home, env, lambda: None)
            cleanup_home(env, home); sweep_home(home)
        run_case("A-fresh-empty", fa)
    if want("B"):
        def fb():
            home = new_home("B"); env = make_env(home)
            case_AB_local_only("B-legacy-exact", home, env,
                               lambda: write_cfg(home, legacy_cfg("127.0.0.1:8787")))
            cleanup_home(env, home); sweep_home(home)
        run_case("B-legacy-owner-shape", fb)
    if want("C"):
        def fc():
            home = new_home("C"); env = make_env(home)
            la, le = f"127.0.0.1:{free_port()}", f"127.0.0.1:{free_port()}"
            case_full_journey("C-full", home, env,
                              lambda: write_cfg(home, legacy_cfg(la, le)))
            cleanup_home(env, home); sweep_home(home)
        run_case("C-legacy-freeports-full-journey", fc)
    if want("D"):
        def fd():
            home = new_home("D"); env = make_env(home)
            la, le = f"127.0.0.1:{free_port()}", f"127.0.0.1:{free_port()}"
            case_full_journey("D-complete", home, env,
                              lambda: write_cfg(home, complete_cfg(la, le)),
                              guided=False)
            cleanup_home(env, home); sweep_home(home)
        run_case("D-complete-config", fd)
    if want("E"):
        def fe():
            case = "E-invalid"
            home = new_home("E"); env = make_env(home)
            with open(os.path.join(home, "config.json"), "w") as f:
                f.write("{not json")
            s = open_dashboard(case, env)
            m = s.mark(); s.send("s")
            ok, _ = s.expect(r"setup (failed|did not complete)", since=m, timeout=20)
            step(case, "malformed config: S fails visibly, dashboard returns", ok and s.proc.poll() is None,
                 excerpt(s, m, 400).replace("\n", " | ")[:400])
            la, le = f"127.0.0.1:{free_port()}", f"127.0.0.1:{free_port()}"
            write_cfg(home, complete_cfg(la, le, max_devices=5))
            m = s.mark(); s.send("s")
            # Either refused with seeded failure msg, or repaired
            # (repairConfigInvariants forces max_devices=1 for
            # remote listeners) and completed. Both keep the
            # dashboard alive; record which path occurred.
            ok_fail, _ = s.expect(r"setup (failed|did not complete)", since=m, timeout=12)
            ok_done = False
            if not ok_fail:
                ok_done, _ = s.expect(r"setup complete — remote access is still OFF", since=m, timeout=15)
            repaired = False
            if ok_done:
                try:
                    repaired = json.load(open(os.path.join(home, "config.json")))["max_devices"] == 1
                except Exception:
                    repaired = False
            step(case, "invalid max_devices: refused OR repaired-to-1, dashboard returns",
                 (ok_fail or (ok_done and repaired)) and s.proc.poll() is None,
                 f"refused={ok_fail} repaired={ok_done and repaired} :: " + excerpt(s, m, 300).replace("\n", " | ")[:300])
            write_cfg(home, complete_cfg(la, le))
            ok_fix = do_setup(case, env, s, expect_prompt=False)
            step(case, "after external fix, S succeeds without prompts",
                 ok_fix and s.proc.poll() is None)
            if not ok_fix:
                s.kill_child(); cleanup_home(env, home); sweep_home(home); return
            quit_dashboard(case, s)
            cleanup_home(env, home); sweep_home(home)
        run_case("E-invalid-recovery", fe)
    if want("F"):
        def ff():
            case = "F-nodeps"
            home = new_home("F")
            env = make_env(home, path="/usr/bin:/bin")
            la, le = f"127.0.0.1:{free_port()}", f"127.0.0.1:{free_port()}"
            write_cfg(home, legacy_cfg(la, le))
            s = open_dashboard(case, env)
            # No cloudflared in PATH: default mode must be external; accept with bare Enter.
            m = s.mark(); s.send("s")
            ok, _ = s.expect(r"Public URL", since=m, timeout=15)
            step(case, "guided URL prompt without cloudflared/qrencode in PATH", ok)
            s.send("https://rc.example.com\r")
            ok, _ = s.expect(r"Tunnel mode \(managed/external\) \[external\]", since=m, timeout=15)
            step(case, "default tunnel mode is external when cloudflared absent", ok,
                 excerpt(s, m, 300).replace("\n", " | ")[:300])
            s.send("\r")
            ok, _ = s.expect(r"setup complete — remote access is still OFF", since=m, timeout=25)
            step(case, "setup completes with defaults, dashboard returned", ok)
            assert_saved_config(case, home, {
                "public_url": "https://rc.example.com",
                "tunnel_mode": "external",
                "max_devices": 1,
                "require_pop": True,
                "e2ee_listen": None,
            })
            if not do_new_app(case, s):
                s.kill_child(); cleanup_home(env, home); sweep_home(home); return
            beat = last_heartbeat(s)
            detach(case, s)
            s = open_dashboard(case, env)
            press_o(case, s, env, expect_on=True)
            do_pair(case, s, env)
            press_o(case, s, env, expect_on=False)
            quit_dashboard(case, s)
            reattach_and_check(case, env, beat)
            cleanup_home(env, home); sweep_home(home)
        run_case("F-missing-dependencies", ff)
    if want("F2"):
        def ff2():
            case = "F2-managed-no-cloudflared"
            home = new_home("F2")
            env = make_env(home, path="/usr/bin:/bin")
            la, le = f"127.0.0.1:{free_port()}", f"127.0.0.1:{free_port()}"
            # CORRECT trigger (false-PASS fix #7): config is fully
            # valid (managed + real tunnel_config file) so the
            # ONLY missing piece is the cloudflared executable.
            yml = write_tunnel_yml(home, le)
            write_cfg(home, complete_cfg(la, le, mode="managed", tunnel_config=yml))
            s = open_dashboard(case, env)
            m = s.mark(); s.send("o", settle=0.8)
            okc, hit = s.expect(r"cloudflared", since=m, timeout=25)
            alive = s.proc.poll() is None
            code, out = cli(env, "status")
            step(case, "managed without cloudflared: O fails naming cloudflared, dashboard alive, remote OFF (daemon itself up)",
                 okc and alive and "daemon up" in out and "remote ON" not in out,
                 (hit or excerpt(s, m, 400)).replace("\n", " | ")[:400])
            code, out = cli(env, "on")
            step(case, "CLI rc on also fails nonzero naming cloudflared",
                 code != 0 and "cloudflared" in out, redact(out)[:300])
            quit_dashboard(case, s)
            cleanup_home(env, home); sweep_home(home)
        run_case("F2-managed-missing-cloudflared", ff2)
    if want("I"):
        def fi():
            case = "I-managed-lifecycle"
            home = new_home("I")
            fakebin = make_fake_cloudflared(home)
            env = make_env(home, path=fakebin + ":/usr/bin:/bin")
            la, le = f"127.0.0.1:{free_port()}", f"127.0.0.1:{free_port()}"
            yml = write_tunnel_yml(home, le)
            write_cfg(home, complete_cfg(la, le, mode="managed", tunnel_config=yml))
            s = open_dashboard(case, env)
            if not do_new_app(case, s):
                s.kill_child(); cleanup_home(env, home); sweep_home(home); return
            beat = last_heartbeat(s)
            detach(case, s)
            s = open_dashboard(case, env)
            press_o(case, s, env, expect_on=True)
            pid1 = fake_pid(home)
            calls = ""
            try:
                calls = open(os.path.join(home, "cloudflared-calls.log")).read()
            except Exception:
                pass
            step(case, "managed tunnel spawned by rc (fake cloudflared run, pid alive)",
                 pid1 is not None and pid_alive(pid1) and "tunnel" in calls and "run" in calls,
                 f"pid={pid1} calls={redact(calls).strip()[:200]}")
            press_o(case, s, env, expect_on=False)
            step(case, "rc off kills ONLY the managed fake tunnel (exact pid dead)",
                 wait_pid_dead(pid1))
            press_o(case, s, env, expect_on=True)
            pid2 = fake_pid(home)
            step(case, "second ON spawns a fresh tunnel pid", pid2 is not None and pid2 != pid1 and pid_alive(pid2),
                 f"pid2={pid2}")
            # Unexpected tunnel death must surface as degraded, not clean ON.
            if pid2:
                cmdline = subprocess.run(["ps", "-p", str(pid2), "-o", "args="],
                                         capture_output=True, text=True).stdout
                verified = "cloudflared" in cmdline
                step(case, "fake tunnel pid identity verified before kill", verified, cmdline.strip()[:200])
                if verified:
                    os.kill(pid2, 9)
            time.sleep(2.0)
            code, out = cli(env, "status")
            # Product behavior (observed): the death watchdog
            # fails CLOSED — exposure disabled, tunnel stopped —
            # rather than lingering DEGRADED. Assert exactly
            # that: never a clean remote ON over a dead tunnel.
            step(case, "unexpected tunnel death fails CLOSED (remote OFF, tunnel stopped)",
                 "remote OFF" in out and "tunnel stopped" in out,
                 out.splitlines()[0] if out.splitlines() else "")
            press_o(case, s, env, expect_on=True)
            pid2b = fake_pid(home)
            step(case, "recovery ON spawns a fresh tunnel pid",
                 pid2b is not None and pid_alive(pid2b), f"pid={pid2b}")
            press_o(case, s, env, expect_on=False)
            step(case, "final OFF kills the recovery tunnel",
                 wait_pid_dead(pid2b))
            quit_dashboard(case, s)
            # TTL expiry via CLI must stop exposure AND the tunnel.
            code, out = cli(env, "expose", "on", "--ttl", "3s")
            pid3 = fake_pid(home)
            step(case, "TTL on: fake tunnel spawned again", code == 0 and pid3 is not None and pid_alive(pid3),
                 f"pid3={pid3} out={redact(out)[:200]}")
            time.sleep(7)
            code, out = cli(env, "status")
            step(case, "TTL expiry: remote OFF and tunnel dead",
                 "remote OFF" in out and wait_pid_dead(pid3),
                 out.splitlines()[0] if out.splitlines() else "")
            reattach_and_check(case, env, beat)
            cleanup_home(env, home); sweep_home(home)
        run_case("I-managed-lifecycle-fake", fi)
    if want("I2"):
        def fi2():
            case = "I2-managed-cloudflared-fails"
            home = new_home("I2")
            fakebin = make_fake_cloudflared(home)
            env = make_env(home, path=fakebin + ":/usr/bin:/bin")
            env["CF_FAKE_FAIL"] = "1"
            la, le = f"127.0.0.1:{free_port()}", f"127.0.0.1:{free_port()}"
            yml = write_tunnel_yml(home, le)
            write_cfg(home, complete_cfg(la, le, mode="managed", tunnel_config=yml))
            s = open_dashboard(case, env)
            m = s.mark(); s.send("o", settle=0.8)
            okf, hit = s.expect(r"cloudflared|failed|error", since=m, timeout=25)
            alive = s.proc.poll() is None
            code, out = cli(env, "status")
            step(case, "failing cloudflared: O fails visibly, dashboard alive, remote OFF, no half-open tunnel",
                 okf and alive and "remote ON" not in out and fake_pid(home) is None,
                 (hit or excerpt(s, m, 300)).replace("\n", " | ")[:300])
            quit_dashboard(case, s)
            cleanup_home(env, home); sweep_home(home)
        run_case("I2-managed-fake-fails", fi2)
    if want("G"):
        def fg():
            case = "G-daemon-running"
            home = new_home("G"); env = make_env(home)
            la, le = f"127.0.0.1:{free_port()}", f"127.0.0.1:{free_port()}"
            write_cfg(home, complete_cfg(la, le))
            s = open_dashboard(case, env)
            press_o(case, s, env, expect_on=True)  # auto-starts daemon (was stopped)
            ok_setup = do_setup(case, env, s, expect_prompt=False)
            step(case, "S while daemon running+exposed: completes, dashboard returned",
                 ok_setup and s.proc.poll() is None)
            if not ok_setup:
                s.kill_child(); cleanup_home(env, home); sweep_home(home); return
            press_o(case, s, env, expect_on=False)
            quit_dashboard(case, s)
            code, out = cli(env, "status")
            step(case, "daemon still running after dashboard quit (separate lifecycle)",
                 "daemon up" in out, out.splitlines()[0] if out.splitlines() else "")
            cleanup_home(env, home); sweep_home(home)
        run_case("G-daemon-running", fg)
    if want("H"):
        def fh():
            case = "H-isolation"
            home = new_home("H"); env = make_env(home)
            la, le = f"127.0.0.1:{free_port()}", f"127.0.0.1:{free_port()}"
            write_cfg(home, complete_cfg(la, le))
            def iso_pid():
                _, out = cli(env, "status")
                mm = re.search(r"Running \(pid (\d+)", out)
                return mm.group(1) if mm else "?"
            def live_ok():
                now = live_daemon_pid(real_env)
                return now == LIVE_BEFORE
            s = open_dashboard(case, env)
            press_o(case, s, env, expect_on=True)  # START isolated daemon
            pid1 = iso_pid()
            step(case, "isolated daemon started by O (pid recorded)", pid1 != "?", f"pid={pid1}")
            step(case, "live daemon untouched after isolated start", live_ok())
            code, out = cli(env, "restart")  # isolated RESTART via CLI
            time.sleep(1.5)
            pid2 = iso_pid()
            step(case, "isolated restart: daemon back under a new pid",
                 code == 0 and pid2 != "?" and pid2 != pid1, f"code={code} pid1={pid1} pid2={pid2}")
            step(case, "live daemon untouched after isolated restart", live_ok())
            code, out = cli(env, "stop")  # isolated STOP via CLI
            time.sleep(0.8)
            down = iso_pid() == "?"
            step(case, "isolated stop: daemon down (cleanup path)", code == 0 and down,
                 f"code={code} out={out.splitlines()[0] if out.splitlines() else ''}")
            step(case, "live daemon untouched after isolated stop", live_ok())
            quit_dashboard(case, s)
            step(case, "isolated daemon stays down after dashboard quit (no respawn)", iso_pid() == "?")
            step(case, "live daemon untouched at end of isolation case", live_ok())
            cleanup_home(env, home); sweep_home(home)
        run_case("H-RC_HOME-isolation", fh)

    live_pid2 = live_daemon_pid(real_env)
    emit(f"\nlive daemon pid after: {live_pid2} (before: {live_pid})")
    if live_pid == "?" and live_pid2 == "?":
        step("SAFETY", "no live daemon in this environment; isolated ops created/killed none globally", True)
    else:
        step("SAFETY", "owner live daemon untouched (same pid)", live_pid == live_pid2 and live_pid != "?")
    emit("\n===== SUMMARY =====")
    # Receipt self-scan: no enrollment capability/secret value may
    # survive redaction into the persisted log (Phase 4).
    LOG.flush()
    try:
        blob = open(LOG_PATH).read()
    except Exception:
        blob = ""
    leaked = re.findall(r"(?:cap|secret)=([A-Za-z0-9_.\-]{20,})", blob)
    step("SAFETY", "receipt log contains no enrollment cap/secret values", not leaked,
         f"leaks={len(leaked)}")
    from collections import Counter
    c = Counter((cs) for cs, _, ok in RESULTS if not ok)
    total = len(RESULTS); passed = sum(1 for _, _, ok in RESULTS if ok)
    emit(f"steps: {passed}/{total} passed")
    for cs, name, ok in RESULTS:
        if not ok:
            emit(f"  FAIL [{cs}] {name}")
    LOG.close()
    sys.exit(0 if passed == total else 1)

if __name__ == "__main__":
    main()
