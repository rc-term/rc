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

Usage: RC_BIN=/path/to/rc python3 tools/blackbox_pty_test.py [A B C ...]
Exit code 0 iff every step passes. Receipts (token-redacted) go to
stdout and $RC_BLACKBOX_LOG (default /tmp/rc-blackbox-receipts.txt).
"""
import fcntl, json, os, re, select, struct, subprocess, sys, tempfile, termios, time

BIN = os.environ.get("RC_BIN") or os.path.join(os.getcwd(), "rc")
WORK = tempfile.mkdtemp(prefix="rcbb-work-")
APP = os.path.join(WORK, "app.sh")
LOG_PATH = os.environ.get("RC_BLACKBOX_LOG", "/tmp/rc-blackbox-receipts.txt")
LOG = open(LOG_PATH, "w")
LIVE_BEFORE = "?"

def emit(s=""):
    print(s, flush=True)
    LOG.write(s + "\n"); LOG.flush()

def redact(s):
    s = re.sub(r"([?&](?:t|token|secret|capability)=)[^&\s\"']+", r"\1<redacted>", s)
    s = re.sub(r"(capability[\"']?\s*[:=]\s*[\"'])[^\"']+", r"\1<redacted>", s)
    return s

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

def cleanup_home(env, home):
    # Stop only the isolated daemon (bare `rc stop` with isolated RC_HOME),
    # then confirm it is gone. Never signals by name/pid from metadata.
    try:
        cli(env, "stop", timeout=15)
    except Exception as e:
        emit(f"cleanup stop: {e}")
    time.sleep(0.5)
    code, out = cli(env, "status", timeout=10)
    emit(f"cleanup check rc status exit={code} (nonzero=daemon down): {out.splitlines()[0] if out.splitlines() else ''}")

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
    step(case, f"Ctrl+\\ detaches (client exits, code={rc})", rc is not None,
         excerpt(sess, m, 250).replace("\n", " | ")[:250])
    sess.kill_child()
    return rc is not None

def last_heartbeat(sess, since=0):
    nums = [int(x) for x in re.findall(r"HEARTBEAT (\d+)", sess.text()[since:])]
    return max(nums) if nums else 0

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
    step(case, f"CLI status confirms {want}", st == want, out.splitlines()[0] if out.splitlines() else "")
    return ok

def do_pair(case, sess):
    m = sess.mark()
    sess.send("p", settle=0.8)
    ok, _ = sess.expect(r"pairing|expires|rc\.example\.com", since=m, timeout=20)
    step(case, "P shows pairing screen (QR/link)", ok,
         excerpt(sess, m, 350).replace("\n", " | ")[:350])
    # Pair full-screen waits for a keypress to return.
    sess.send(" ", settle=0.6)
    ok2, _ = sess.expect(KEYS, since=m, timeout=15)
    step(case, "P returns to dashboard on keypress", ok2)
    return ok and ok2

def do_verify(case, sess):
    m = sess.mark()
    sess.send("v", settle=0.8)
    ok, _ = sess.expect(r"RC Security Verification", since=m, timeout=15)
    step(case, "V opens verification report", ok)
    ok2, _ = sess.expect(r"Ingress-boundary canary \(tap\).*PASS", since=m, timeout=30)
    step(case, "Level A tap PASS line", ok2)
    ok3, _ = sess.expect(r"Result:", since=m, timeout=20)
    step(case, "verify report completes (Result line)", ok3,
         excerpt(sess, m, 700).replace("\n", " | ")[:700])
    sess.send(" ", settle=0.6)
    ok4, _ = sess.expect(KEYS, since=m, timeout=15)
    step(case, "V returns to dashboard on keypress", ok4)
    return ok and ok3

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
    advanced = mx > min_beat
    while time.time() < deadline and not advanced:
        s._pump(0.4)
        vals = [int(x) for x in re.findall(r"HEARTBEAT (\d+)", s.text()[m:])]
        if vals and max(vals) > min_beat:
            advanced = True; mx = max(vals)
    step(case, f"reattach: heartbeat advanced past {min_beat} (now {mx})", advanced)
    detach(case, s)
    return advanced

def quit_dashboard(case, sess):
    if sess.proc.poll() is not None:
        sess.kill_child(); return
    sess.send("q", settle=0.5)
    rc = sess.wait_exit(timeout=8)
    step(case, f"Q quits dashboard cleanly (code={rc})", rc is not None)
    sess.kill_child()

def ls_text(env):
    code, out = cli(env, "ls")
    return redact(out).strip().splitlines()[0] if out.strip() else f"(ls exit {code})"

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
    time.sleep(0.8)

def case_AB_local_only(case, home, env, seed_fn):
    seed_fn()
    s = open_dashboard(case, env)
    if not do_setup(case, env, s, url="https://rc.example.com", mode="external"):
        s.kill_child(); return
    if not do_new_app(case, s):
        s.kill_child(); return
    beat = last_heartbeat(s)
    detach(case, s)
    emit(f"[{case}] state after detach: rc ls = {ls_text(env)}")
    s = open_dashboard(case, env)
    if port_busy(8787):
        # Default ports owned by the environment's real daemon
        # (owner machine): isolated daemon cannot bind them.
        # Product-correct behavior = dashboard survives with an
        # error, exposure stays OFF. (In CI, where 8787 is free,
        # the else branch exercises O on/off instead.)
        m = s.mark()
        s.send("o", settle=0.8)
        s.expect(r"remote ON|error|bind|failed|address", since=m, timeout=20)
        alive = s.proc.poll() is None
        code, out = cli(env, "status")
        step(case, "O with 8787 owned by live daemon: dashboard survives, remote stays OFF (environmental)",
             alive and "remote ON" not in out,
             excerpt(s, m, 300).replace("\n", " | ")[:300])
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
    else:
        if not do_setup(case, env, s, expect_prompt=False):
            s.kill_child(); return
    if not do_new_app(case, s):
        s.kill_child(); return
    beat = last_heartbeat(s)
    detach(case, s)
    emit(f"[{case}] state after detach: rc ls = {ls_text(env)}")
    s = open_dashboard(case, env)
    press_o(case, s, env, expect_on=True)
    do_pair(case, s)
    do_verify(case, s)
    press_o(case, s, env, expect_on=False)
    emit(f"[{case}] state after remote off: rc ls = {ls_text(env)}")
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

def run_case(name, fn):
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
            ok, _ = s.expect(r"setup did not complete", since=m, timeout=20)
            step(case, "malformed config: S fails visibly, dashboard returns", ok and s.proc.poll() is None,
                 excerpt(s, m, 400).replace("\n", " | ")[:400])
            la, le = f"127.0.0.1:{free_port()}", f"127.0.0.1:{free_port()}"
            write_cfg(home, complete_cfg(la, le, max_devices=5))
            m = s.mark(); s.send("s")
            # Either refused with seeded failure msg, or repaired
            # (repairConfigInvariants forces max_devices=1 for
            # remote listeners) and completed. Both keep the
            # dashboard alive; record which path occurred.
            ok_fail, _ = s.expect(r"setup did not complete", since=m, timeout=12)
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
            if not do_setup(case, env, s, expect_prompt=False):
                s.kill_child(); cleanup_home(env, home); sweep_home(home); return
            step(case, "after external fix, S succeeds without prompts", True)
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
            if not do_new_app(case, s):
                s.kill_child(); cleanup_home(env, home); sweep_home(home); return
            beat = last_heartbeat(s)
            detach(case, s)
            s = open_dashboard(case, env)
            press_o(case, s, env, expect_on=True)
            do_pair(case, s)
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
            write_cfg(home, complete_cfg(la, le, mode="managed"))
            s = open_dashboard(case, env)
            m = s.mark(); s.send("o", settle=0.8)
            s.expect(r"cloudflared|remote ON|error|failed", since=m, timeout=25)
            alive = s.proc.poll() is None
            code, out = cli(env, "status")
            step(case, "managed without cloudflared: O fails visibly, dashboard alive, remote OFF",
                 alive and "remote ON" not in out,
                 excerpt(s, m, 400).replace("\n", " | ")[:400])
            quit_dashboard(case, s)
            cleanup_home(env, home); sweep_home(home)
        run_case("F2-managed-missing-cloudflared", ff2)
    if want("G"):
        def fg():
            case = "G-daemon-running"
            home = new_home("G"); env = make_env(home)
            la, le = f"127.0.0.1:{free_port()}", f"127.0.0.1:{free_port()}"
            write_cfg(home, complete_cfg(la, le))
            s = open_dashboard(case, env)
            press_o(case, s, env, expect_on=True)  # auto-starts daemon (was stopped)
            if not do_setup(case, env, s, expect_prompt=False):
                s.kill_child(); cleanup_home(env, home); sweep_home(home); return
            step(case, "S while daemon running+exposed: idempotent, dashboard returned", True)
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
