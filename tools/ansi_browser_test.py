#!/usr/bin/env python3
"""Optional dev-only browser regression test for the ANSI SGR renderer.

Not part of `make check` and not a runtime dependency: Python 3 stdlib plus
a locally installed Chrome/Chromium. It verifies the production parser in
web/app.js by extracting that exact code section and evaluating it in the
browser, then exercises the real daemon + native keeper sessions end to
end (styled
spans, hostile sequences rendered as inert text, no injected elements).

It runs fully isolated environments (temporary RC_HOME and Chrome
profile) and never touches live sessions, tunnels or devices.

Usage:
    python3 tools/ansi_browser_test.py [--parser-only] [--keep-tmp]
        [--chrome PATH]

Exit code 0 means every check passed. A median render-pipeline timing for
a large colored fixture is printed for before/after comparisons.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

FAILURES = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else " :: " + str(detail)))
    if not ok:
        FAILURES.append(name)


# --- Minimal WebSocket client (stdlib only, enough for CDP) ----------------

class WS:
    def __init__(self, url):
        m = re.match(r"ws://([^/:]+):(\d+)(/.*)", url)
        self.sock = socket.create_connection((m.group(1), int(m.group(2))), timeout=30)
        self.sock.settimeout(30)
        key = base64.b64encode(os.urandom(16)).decode()
        req = ("GET %s HTTP/1.1\r\nHost: %s:%s\r\nUpgrade: websocket\r\n"
               "Connection: Upgrade\r\nSec-WebSocket-Key: %s\r\n"
               "Sec-WebSocket-Version: 13\r\n\r\n") % (m.group(3), m.group(1), m.group(2), key)
        self.sock.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("websocket handshake closed")
            buf += chunk
        if b"101" not in buf.split(b"\r\n")[0]:
            raise RuntimeError("websocket handshake failed: %r" % buf[:200])

    def _send(self, payload, opcode=1):
        data = payload.encode() if isinstance(payload, str) else payload
        mask = os.urandom(4)
        ln = len(data)
        if ln < 126:
            hdr = struct.pack("!BB", 0x80 | opcode, 0x80 | ln)
        elif ln < 65536:
            hdr = struct.pack("!BBH", 0x80 | opcode, 0x80 | 126, ln)
        else:
            hdr = struct.pack("!BBQ", 0x80 | opcode, 0x80 | 127, ln)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        self.sock.sendall(hdr + mask + masked)

    def _recv_exact(self, n):
        out = b""
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise RuntimeError("websocket closed")
            out += chunk
        return out

    def recv(self):
        payload = b""
        while True:
            b0, b1 = self._recv_exact(2)
            fin = b0 & 0x80
            opcode = b0 & 0x0F
            ln = b1 & 0x7F
            if ln == 126:
                ln = struct.unpack("!H", self._recv_exact(2))[0]
            elif ln == 127:
                ln = struct.unpack("!Q", self._recv_exact(8))[0]
            data = self._recv_exact(ln) if ln else b""
            if opcode == 9:  # ping -> pong
                self._send(data, opcode=10)
                continue
            if opcode in (1, 2, 0):
                payload += data
                if fin:
                    return payload.decode()
            elif opcode == 8:
                raise RuntimeError("websocket close frame")

    def call(self, method, params=None, counter=[0]):
        counter[0] += 1
        mid = counter[0]
        self._send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        while True:
            msg = json.loads(self.recv())
            if msg.get("id") == mid:
                return msg

    def evaluate(self, expression):
        msg = self.call("Runtime.evaluate",
                        {"expression": expression, "returnByValue": True, "awaitPromise": True})
        result = msg.get("result", {}).get("result", {})
        if "exceptionDetails" in msg.get("result", {}):
            raise RuntimeError("JS exception: %s" % json.dumps(msg["result"]["exceptionDetails"])[:500])
        if result.get("type") == "undefined":
            return None
        return result.get("value")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def find_chrome(explicit):
    if explicit:
        return explicit
    for cand in ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                 shutil.which("google-chrome"), shutil.which("chromium"),
                 shutil.which("chrome")):
        if cand and os.path.exists(cand):
            return cand
    raise SystemExit("Chrome/Chromium not found; pass --chrome PATH")


def start_chrome(chrome_bin, tmp):
    port = free_port()
    profile = os.path.join(tmp, "chrome-profile")
    proc = subprocess.Popen(
        [chrome_bin, "--headless=new", "--disable-gpu", "--mute-audio",
         "--remote-debugging-port=%d" % port, "--user-data-dir=" + profile,
         "about:blank"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 30
    ws_url = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(
                    "http://127.0.0.1:%d/json/list" % port, timeout=2) as r:
                for page in json.load(r):
                    if page.get("type") == "page" and page.get("webSocketDebuggerUrl"):
                        ws_url = page["webSocketDebuggerUrl"]
                        break
            if ws_url:
                break
        except Exception:
            pass
        time.sleep(0.2)
    if not ws_url:
        proc.kill()
        raise SystemExit("Chrome did not expose a DevTools endpoint")
    ws = WS(ws_url)
    ws.call("Page.enable")
    ws.call("Runtime.enable")
    return proc, ws


def parser_section():
    src = open(os.path.join(os.path.dirname(__file__), "..", "web", "app.js")).read()
    start = src.index("const ANSI_STD")
    end = src.index("function truncateVisible")
    return src[start:end]


PARSER_JS = r"""
(() => {
  const terminal = document.createElement('div');
  document.body.appendChild(terminal);
  __PARSER_SECTION__
  const out = {};
  const renderInto = (create) => { terminal.innerHTML = ''; create(); };
  function spans() { return Array.from(terminal.querySelectorAll('span')); }
  function texts() { return spans().map((s) => s.textContent); }

  // 1. Standard/fg/bg + bold + reset positioning.
  renderTerminal('\x1b[31mred\x1b[0m plain \x1b[1;32mboldgreen\x1b[0m');
  out.basic = spans().map((s) => [s.textContent, s.style.color, s.style.fontWeight]);
  out.basicText = terminal.textContent;

  // 2. 256-color and truecolor.
  renderTerminal('\x1b[38;5;196mC256\x1b[48;5;240mBG\x1b[0m \x1b[38;2;10;20;30mTRUE\x1b[0m');
  out.c256 = spans().map((s) => [s.textContent, s.style.color, s.style.backgroundColor]);
  out.trueText = terminal.textContent;

  // 3. Attributes: dim, italic, underline, inverse.
  renderTerminal('\x1b[2mDIM\x1b[0m\x1b[3mIT\x1b[0m\x1b[4mUL\x1b[0m\x1b[7mINV\x1b[0m');
  out.attrs = spans().map((s) => [s.textContent, s.style.opacity, s.style.fontStyle,
                                  s.style.textDecoration, s.style.color, s.style.backgroundColor]);

  // 4. OSC clipboard + hyperlink: payloads dropped, visible text kept.
  renderTerminal('a\x1b]52;c;UFJPVkVOVEVE\x07b\x1b]8;;https://evil.example\x1b\\LINK\x1b]8;;\x1b\\c');
  out.oscText = terminal.textContent;
  out.oscEsc = terminal.textContent.includes('\x1b');

  // 5. Hostile markup stays inert text.
  window.__pwned = 0;
  renderTerminal('\x1b[31m<script>window.__pwned=1</scr' + 'ipt>\x1b[0m');
  out.hostileScriptText = terminal.textContent;
  renderTerminal('<img src=x onerror="window.__pwned=2">');
  out.pwned = window.__pwned;
  out.imgCount = terminal.querySelectorAll('img').length;
  out.scriptCount = terminal.querySelectorAll('script').length;
  out.hostileText = terminal.textContent;

  // 6. Malformed sequences: no crash, following text intact.
  renderTerminal('ok1\x1b[38;5;9999bad\x1b[38;2;1;2short\x1b[31');
  out.malformed1 = terminal.textContent;
  renderTerminal('ok2\x1b]52;c;unterminated');
  out.malformed2 = terminal.textContent;
  renderTerminal('ok3\x1b');
  out.malformed3 = terminal.textContent;
  renderTerminal('ok4\x1b[?25l\x1b[2K\x1b[31mred-again\x1b[0m');
  out.malformed4 = terminal.textContent;

  // 7. stripANSI: plain derivation, escapes and C0 (except LF/TAB) removed.
  out.plain = stripANSI('\x1b[1;34mhi\x1b[0m\tthere\x07\n\x1b]8;;u\x07link\x1b]8;;\x07');

  // 8. Segment bound falls back to plain text without escapes.
  let big = '';
  for (let i = 0; i < 40000; i++) big += '\x1b[3' + (i % 8) + 'mx';
  out.boundNull = parseANSIRuns(big) === null;
  const boundPlain = stripANSI(big);
  out.boundPlainClean = !boundPlain.includes('\x1b') && boundPlain.length === 40000;

  // 9. Single-pass pipeline (present after the L-1 refactor).
  out.hasSinglePass = (typeof analyzeSnapshot === 'function');
  if (out.hasSinglePass) {
    const fixture = '\x1b[31mred\n\n\n\n\x1b[0m' + '-'.repeat(120) + '\n\x1b[32mgreen';
    const a = analyzeSnapshot(fixture);
    out.singlePlainMatches = a.plain === stripANSI(fixture);
    out.singlePlainHasTabPreserved = analyzeSnapshot('a\tb').plain === 'a\tb';
    const shownWrap = displaySegments(a, true);
    out.wrapBlankCollapsed = !plainFromSegments(shownWrap).includes('\n\n\n');
    out.wrapSeparatorClamped = plainFromSegments(shownWrap).split('\n')
      .some((l) => l.startsWith('-'.repeat(44) + ' …'));
    const shownRaw = displaySegments(a, false);
    out.rawPreserved = plainFromSegments(shownRaw) === a.plain.replace(/\t/g, '  ');
    renderSegments(shownWrap);
    out.singleRenderText = terminal.textContent;
  }
  return out;
})()
"""


def run_parser_checks(ws):
    result = ws.evaluate(PARSER_JS.replace('__PARSER_SECTION__', parser_section()))
    basic = {s[0]: s for s in result["basic"]}
    check("parser: fg color + reset + bold segments",
          basic.get("red", [None, ""])[1] == "rgb(205, 49, 49)" and
          basic.get("boldgreen", [None, "", ""])[1] == "rgb(13, 188, 121)" and
          basic.get("boldgreen", [None, "", ""])[2] == "700" and
          result["basicText"] == "red plain boldgreen", result["basic"])
    c256 = {s[0]: s for s in result["c256"]}
    check("parser: 256-color fg/bg",
          c256.get("C256", [None, ""])[1] == "rgb(255, 0, 0)" and
          c256.get("BG", [None, "", ""])[2] == "rgb(88, 88, 88)", result["c256"])
    check("parser: truecolor fg",
          any(s[0] == "TRUE" and s[1] == "rgb(10, 20, 30)" for s in result["c256"]) and
          result["trueText"] == "C256BG TRUE", result["c256"])
    attrs = {a[0]: a for a in result["attrs"]}
    check("parser: dim/italic/underline/inverse",
          attrs.get("DIM", [None, ""])[1] == "0.62" and
          attrs.get("IT", [None, "", ""])[2] == "italic" and
          attrs.get("UL", [None, "", "", ""])[3] == "underline" and
          attrs.get("INV", [None] * 6)[4] != "" and attrs["INV"][5] != "", result["attrs"])
    check("parser: OSC payloads dropped, text kept",
          result["oscText"] == "abLINKc" and not result["oscEsc"], result["oscText"])
    check("parser: hostile markup inert",
          result["pwned"] == 0 and result["imgCount"] == 0 and result["scriptCount"] == 0 and
          "<script>" in result["hostileScriptText"] and "<img" in result["hostileText"],
          result["hostileText"])
    check("parser: malformed sequences keep text",
          result["malformed1"] == "ok1adhort" and
          result["malformed2"] == "ok2" and result["malformed3"] == "ok3" and
          result["malformed4"] == "ok4red-again", result)
    check("parser: stripANSI plain derivation",
          result["plain"] == "hi\tthere\nlink", repr(result["plain"]))
    check("parser: segment bound falls back cleanly",
          result["boundNull"] and result["boundPlainClean"], result)
    if result.get("hasSinglePass"):
        check("single-pass: plain matches stripANSI, tabs preserved",
              result["singlePlainMatches"] and result["singlePlainHasTabPreserved"], result)
        check("single-pass: wrap collapses blanks and clamps separators",
              result["wrapBlankCollapsed"] and result["wrapSeparatorClamped"], result)
        check("single-pass: raw mode preserves unmodified text",
              result["rawPreserved"], result)
    return result


PERF_JS_TMPL = r"""
(() => {
  const terminal = document.createElement('div');
  document.body.appendChild(terminal);
  __PARSER_SECTION__
  let fixture = '';
  for (let i = 0; i < 2000; i++) {
    fixture += '\x1b[1;3' + (i % 8) + 'mline ' + i +
      ' \x1b[38;5;' + (i % 232 + 16) + 'mcolored text here\x1b[0m tail\n';
  }
  function oldPipeline(t) {
    const p = stripANSI(t);
    for (const line of t.split('\n')) stripANSI(line);
    renderTerminal(t);
    return p.length;
  }
  function median(xs) { xs.sort((a, b) => a - b); return xs[Math.floor(xs.length / 2)]; }
  function bench(fn) {
    const times = [];
    for (let r = 0; r < 5; r++) {
      const t0 = performance.now();
      fn(fixture);
      times.push(performance.now() - t0);
    }
    return Math.round(median(times) * 10) / 10;
  }
  const out = { oldMs: bench(oldPipeline) };
  if (typeof analyzeSnapshot === 'function') {
    out.newMs = bench((t) => {
      const a = analyzeSnapshot(t);
      renderSegments(displaySegments(a, true));
      return a.plain.length;
    });
  }
  return out;
})()
"""


def isolated_env(tmp, extra=None, sub=""):
    env = dict(os.environ)
    env.pop("TMUX", None)
    env.pop("TMUX_PANE", None)
    env.pop("TMUX_TMPDIR", None)
    env["RC_HOME"] = os.path.join(tmp, sub + "rc-home")
    if extra:
        env.update(extra)
    return env


def e2e_fixture(path):
    esc = "\x1b"
    lines = [
        esc + "[31mE2E_RED_MARKER" + esc + "[0m plain",
        esc + "[1;32mE2E_BOLD_GREEN" + esc + "[0m",
        esc + "[38;5;196mE2E_256_FG" + esc + "[0m " + esc + "[48;5;240mE2E_256_BG" + esc + "[0m",
        esc + "[38;2;10;20;30mE2E_TRUECOLOR" + esc + "[0m",
        "E2E_BEFORE" + esc + "]52;c;UFJPVkVOVEVE_B64" + "\x07" + "E2E_AFTER_OSC",
        "<script>window.__e2ePwned=1</scr" + "ipt> E2E_HOSTILE_TEXT",
        "-" * 160,
        "E2E_END_MARKER",
    ]
    with open(path, "wb") as f:
        f.write(("\n".join(lines) + "\n").encode())


def run_e2e(tmp, repo):
    env = isolated_env(tmp)
    os.makedirs(env["RC_HOME"], exist_ok=True)
    os.chmod(env["RC_HOME"], 0o700)
    port = free_port()
    rc_bin = os.path.join(tmp, "rc")
    subprocess.run(["go", "build", "-trimpath", "-o", rc_bin, "."],
                   cwd=repo, env=env, check=True, capture_output=True)
    with open(os.path.join(env["RC_HOME"], "config.json"), "w") as f:
        json.dump({"listen": "127.0.0.1:%d" % port,
                   "public_url": "http://127.0.0.1:%d" % port}, f)
    os.chmod(os.path.join(env["RC_HOME"], "config.json"), 0o600)

    fixture = os.path.join(tmp, "fixture.txt")
    e2e_fixture(fixture)
    # cat prints the fixture then stays alive echoing stdin, so the
    # keeper session persists for snapshot reads (a bare cat would
    # exit and take the session with it).
    subprocess.run([rc_bin, "run", "--name", "fixture", "--detach", "--",
                    "/bin/sh", "-c", 'cat "$1"; exec cat', "rc-fixture", fixture],
                   env=env, check=True, capture_output=True)
    daemon = subprocess.Popen([rc_bin, "daemon"], env=env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        # Wait for the daemon HTTP listener (generic 404 before pairing).
        deadline = time.time() + 20
        up = False
        while time.time() < deadline:
            try:
                urllib.request.urlopen("http://127.0.0.1:%d/" % port, timeout=2)
                up = True
                break
            except urllib.error.HTTPError as e:
                up = e.code in (401, 404)
                break
            except Exception:
                time.sleep(0.2)
        check("e2e: daemon starts isolated", up)
        subprocess.run([rc_bin, "share", "fixture"], env=env, check=True, capture_output=True)
        time.sleep(0.6)

        pair_out = subprocess.run([rc_bin, "pair"], env=env, check=True,
                                  capture_output=True, text=True).stdout
        m = re.search(r"/pair/([^#\s]+)#([^\s]+)", pair_out)
        check("e2e: pair link issued", bool(m), pair_out[:200])
        capability = m.group(1)
        # Fragment is "<secret>.<macPubkeyB64u>"; the enrollment secret is
        # only the part before the dot (see web/pair.js parseFragment).
        secret = m.group(2).split(".")[0]
        body = json.dumps({"code": secret, "name": "CDP Test"}).encode()
        req = urllib.request.Request(
            "http://127.0.0.1:%d/enroll/%s" % (port, capability), data=body,
            headers={"Content-Type": "application/json", "X-RC-CSRF": "1",
                     "Origin": "http://127.0.0.1:%d" % port}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as resp:
            cookie_hdr = resp.headers.get("Set-Cookie", "")
        cm = re.search(r"rc_session=([^;]+)", cookie_hdr)
        check("e2e: enrollment sets device cookie", bool(cm), cookie_hdr[:120])
        token = cm.group(1) if cm else ""

        def stop():
            daemon.terminate()
            try:
                daemon.wait(timeout=5)
            except Exception:
                daemon.kill()
            # Stop only this harness's own keepers (exact names in
            # the isolated RC_HOME); never signal by process name.
            for nm in ("fixture", "streamer"):
                subprocess.run([rc_bin, "stop", nm], env=env, capture_output=True)

        return port, token, stop, env, rc_bin
    except Exception:
        daemon.terminate()
        try:
            daemon.wait(timeout=5)
        except Exception:
            daemon.kill()
        subprocess.run([rc_bin, "stop", "fixture"], env=env, capture_output=True)
        raise


def run_e2e_browser_checks(ws, port, token):
    ws.call("Network.enable")
    ws.call("Network.setCookie", {"name": "rc_session", "value": token,
                                  "domain": "127.0.0.1", "path": "/",
                                  "httpOnly": True})
    ws.call("Page.navigate", {"url": "http://127.0.0.1:%d/" % port})
    deadline = time.time() + 20
    opened = False
    while time.time() < deadline:
        state = ws.evaluate(
            "(() => { const row = document.querySelector('.session-row');"
            " if (row) { row.click(); return 'clicked'; }"
            " const t = document.getElementById('terminal');"
            " return t && t.textContent.includes('E2E_END_MARKER') ? 'shown' : 'wait'; })()")
        if state in ("clicked", "shown"):
            opened = True
            break
        time.sleep(0.3)
    if not opened:
        try:
            dbg = ws.evaluate(
                "JSON.stringify({url: location.href, title: document.title,"
                " body: document.body ? document.body.innerText.slice(0, 400) : '',"
                " dashError: (document.getElementById('dashError') || {}).textContent,"
                " status: (document.getElementById('statusText') || {}).textContent})")
            print("DEBUG page state:", dbg)
            cookies = ws.call("Network.getAllCookies")
            print("DEBUG cookies:", json.dumps(cookies)[:400])
        except Exception as exc:  # diagnostics only
            print("DEBUG failed:", exc)
    check("e2e: dashboard lists shared fixture session", opened)
    deadline = time.time() + 20
    result = None
    while time.time() < deadline:
        result = ws.evaluate(r"""
(() => {
  const t = document.getElementById('terminal');
  if (!t || !t.textContent.includes('E2E_END_MARKER')) return null;
  const spans = Array.from(t.querySelectorAll('span'));
  const byText = (txt) => spans.find((s) => s.textContent.includes(txt)) || null;
  const red = byText('E2E_RED_MARKER');
  const green = byText('E2E_BOLD_GREEN');
  return {
    text: t.textContent,
    escFree: !t.textContent.includes('\x1b'),
    redColor: red ? red.style.color : '',
    greenColor: green ? green.style.color : '',
    greenWeight: green ? green.style.fontWeight : '',
    truePresent: !!byText('E2E_TRUECOLOR'),
    oscPayloadGone: !t.textContent.includes('UFJPVkVOVEVE') && t.textContent.includes('E2E_AFTER_OSC'),
    scriptText: t.textContent.includes('E2E_HOSTILE_TEXT'),
    imgCount: t.querySelectorAll('img').length,
    pwned: window.__e2ePwned || 0,
  };
})()""")
        if result:
            break
        time.sleep(0.3)
    check("e2e: fixture rendered in terminal", result is not None, result)
    if result:
        check("e2e: ANSI colors reach the DOM",
              result["redColor"] == "rgb(205, 49, 49)" and
              result["greenColor"] == "rgb(13, 188, 121)" and
              result["greenWeight"] == "700" and result["truePresent"], result)
        check("e2e: OSC payload invisible, hostile text inert",
              result["escFree"] and result["oscPayloadGone"] and result["scriptText"] and
              result["imgCount"] == 0 and result["pwned"] == 0, result)


def wait_until(ws, expr, timeout=25):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            value = ws.evaluate(expr)
        except Exception:
            value = None
        if value:
            return value
        time.sleep(0.25)
    return None


def api_get_json(port, token, path):
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path),
                                 headers={"Cookie": "rc_session=" + token})
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.load(resp)


def run_stream_checks(ws, port, token, env, rc_bin):
    """Select & Copy mode against a continuously streaming pane."""
    subprocess.run([rc_bin, "run", "--name", "streamer", "--detach", "--",
                    "/bin/sh", "-c",
                    "i=1; while [ $i -le 260 ]; do echo STREAM-LINE-$i; i=$((i+1)); done; "
                    "while true; do echo STREAM-LINE-$i; i=$((i+1)); sleep 0.5; done"],
                   env=env, check=True, capture_output=True)
    subprocess.run([rc_bin, "share", "streamer"], env=env, check=True, capture_output=True)
    # Back to dashboard, open the streamer session.
    ws.evaluate("(() => { const b = document.getElementById('backBtn');"
                " if (b && !b.classList.contains('hidden')) b.click(); return true; })()")
    opened = wait_until(ws, """
(() => {
  const rows = Array.from(document.querySelectorAll('.session-row'));
  const row = rows.find((r) => r.textContent.includes('streamer'));
  if (row) { row.click(); return 'clicked'; }
  const t = document.getElementById('terminal');
  return t && t.textContent.includes('STREAM-LINE-259') ? 'shown' : null;
})()""")
    check("stream: streamer session opens and streams", opened is not None)
    shown = wait_until(ws, "(() => { const t = document.getElementById('terminal');"
                           " return t && t.textContent.includes('STREAM-LINE-259'); })()")
    check("stream: burst output rendered live", bool(shown))

    # Clipboard capture stub (records exactly what the app writes).
    ws.evaluate("""
(() => {
  window.__copied = [];
  const cap = (t) => { window.__copied.push(t); return Promise.resolve(); };
  try { navigator.clipboard.writeText = cap; }
  catch (e) { Object.defineProperty(navigator, 'clipboard', { value: { writeText: cap }, configurable: true }); }
  window.__origExec = document.execCommand ? document.execCommand.bind(document) : null;
  if (window.__origExec) {
    document.execCommand = (cmd) => {
      if (cmd !== 'copy') return window.__origExec(cmd);
      const el = document.activeElement;
      if (el && typeof el.value === 'string' && el.selectionStart != null) {
        window.__copied.push(el.value.slice(el.selectionStart, el.selectionEnd));
        return true;
      }
      return false;
    };
  }
  const p = document.getElementById('prompt');
  p.value = 'draft-keep-me';
  p.dispatchEvent(new Event('input', { bubbles: true }));
  return true;
})()""")

    def menu_click(item_id):
        ws.evaluate("(() => { const m = document.getElementById('overflowMenu');"
                    " if (m.classList.contains('hidden')) document.getElementById('menuBtn').click();"
                    " document.getElementById('%s').click(); return true; })()" % item_id)

    # Quick actions: entire buffer + last 200 lines.
    menu_click("copyBuffer")
    time.sleep(0.5)
    res = ws.evaluate("(() => ({ n: window.__copied.length,"
                      " has: window.__copied.length ? window.__copied[0].includes('STREAM-LINE-250') : false,"
                      " esc: window.__copied.length ? window.__copied[0].includes('\\x1b') : true,"
                      " fb: document.getElementById('feedback').textContent }))()")
    check("copy: entire buffer is plain text with feedback",
          res["n"] == 1 and res["has"] and not res["esc"] and "entire available buffer" in res["fb"], res)
    menu_click("copyLast")
    time.sleep(0.5)
    res = ws.evaluate("(() => { const t = window.__copied.length > 1 ? window.__copied[1] : '';"
                      " return { lines: t ? t.split('\\n').length : 0,"
                      " head: t.split('\\n').find((l) => l.startsWith('STREAM-LINE-')) || '',"
                      " esc: t.includes('\\x1b'),"
                      " fb: document.getElementById('feedback').textContent }; })()")
    check("copy: last 200 lines slices exactly 200 plain lines",
          res["lines"] == 200 and res["head"].startswith("STREAM-LINE-") and not res["esc"]
          and "Copied last 200 lines" in res["fb"], res)

    # Enter select mode and capture the frozen lines.
    menu_click("selectCopy")
    time.sleep(0.4)
    frozen = ws.evaluate(r"""
(() => {
  const t = document.getElementById('terminal');
  const bar = document.getElementById('selectBar');
  const lines = Array.from(t.querySelectorAll('.select-line'))
    .map((el) => el.textContent.replace(/\u00A0/g, ''));
  window.__frozenLines = lines;
  const nums = lines.map((l) => { const m = l.match(/^STREAM-LINE-(\d+)$/); return m ? Number(m[1]) : -1; });
  return { barVisible: !bar.classList.contains('hidden'), count: lines.length,
           maxNum: Math.max.apply(null, nums), info: document.getElementById('selectInfo').textContent };
})()""")
    check("select: mode freezes snapshot as tappable lines",
          frozen["barVisible"] and frozen["count"] > 200 and frozen["maxNum"] >= 260, frozen)

    # One tap selects from that line to the end of the frozen buffer.
    picked = ws.evaluate(r"""
(() => {
  const lines = window.__frozenLines;
  const idxs = lines.map((l, i) => l.startsWith('STREAM-LINE-') ? i : -1).filter((i) => i >= 0);
  const a = idxs[10], b = idxs[14];
  document.querySelector('.select-line[data-line="' + a + '"]').click();
  document.getElementById('selectCopyRange').click();
  window.__rangeAB = [a, b];
  return { a: a, b: b };
})()""")
    time.sleep(0.5)
    res = ws.evaluate(r"""
(() => {
  const a = window.__rangeAB[0];
  const expected = window.__frozenLines.slice(a).join('\n');
  const got = window.__copied.length > 2 ? window.__copied[2] : '';
  return { exact: got === expected, gotHead: got.split('\n')[0] || '',
           fb: document.getElementById('feedback').textContent,
           info: document.getElementById('selectInfo').textContent };
})()""")
    check("select: one tap copies from tapped line to end of buffer",
          res["exact"] and "Copied lines" in res["fb"] and "end" in res["info"], res)

    # Every tap re-anchors start at the tapped line, always ending at the
    # last frozen line: below the previous start first...
    ws.evaluate(r"""
(() => {
  const b = window.__rangeAB[1];
  document.querySelector('.select-line[data-line="' + b + '"]').click();
  document.getElementById('selectCopyRange').click();
  return true;
})()""")
    time.sleep(0.5)
    res = ws.evaluate(r"""
(() => {
  const b = window.__rangeAB[1];
  const expected = window.__frozenLines.slice(b).join('\n');
  const got = window.__copied.length > 3 ? window.__copied[3] : '';
  return { exact: got === expected,
           fb: document.getElementById('feedback').textContent,
           info: document.getElementById('selectInfo').textContent };
})()""")
    check("select: re-tap below moves start, still to end of buffer",
          res["exact"] and "Copied lines" in res["fb"] and "end" in res["info"], res)

    # ...then above the previous start: same copy-to-end rule.
    ws.evaluate(r"""
(() => {
  const lines = window.__frozenLines;
  const idxs = lines.map((l, i) => l.startsWith('STREAM-LINE-') ? i : -1).filter((i) => i >= 0);
  window.__above = idxs[5];
  document.querySelector('.select-line[data-line="' + window.__above + '"]').click();
  document.getElementById('selectCopyRange').click();
  return true;
})()""")
    time.sleep(0.5)
    res = ws.evaluate(r"""
(() => {
  const expected = window.__frozenLines.slice(window.__above).join('\n');
  const got = window.__copied.length > 4 ? window.__copied[4] : '';
  return { exact: got === expected,
           fb: document.getElementById('feedback').textContent,
           info: document.getElementById('selectInfo').textContent };
})()""")
    check("select: re-tap above moves start up, still to end of buffer",
          res["exact"] and "Copied lines" in res["fb"] and "end" in res["info"], res)

    time.sleep(2.0)  # streaming must continue server-side while DOM stays frozen
    res = ws.evaluate(r"""
(() => {
  const t = document.getElementById('terminal');
  const now = Array.from(t.querySelectorAll('.select-line'))
    .map((el) => el.textContent.replace(/\u00A0/g, ''));
  return { unchanged: JSON.stringify(now) === JSON.stringify(window.__frozenLines),
           stillFrozen: t.querySelectorAll('.select-line').length === window.__frozenLines.length };
})()""")
    sessions = api_get_json(port, token, "/api/sessions")["sessions"]
    streamer_id = next(s["id"] for s in sessions if s["name"] == "streamer")
    snap_text = api_get_json(port, token,
                             "/api/sessions/" + urllib.parse.quote(streamer_id, safe="") + "/snapshot")["text"]
    advanced = ("STREAM-LINE-%d" % (frozen["maxNum"] + 2)) in snap_text
    check("select: DOM frozen while live session keeps advancing",
          res["unchanged"] and res["stillFrozen"] and advanced, (res, frozen["maxNum"]))

    # Copy-all from frozen state.
    ws.evaluate("document.getElementById('selectCopyAll').click()")
    time.sleep(0.5)
    res = ws.evaluate(r"""
(() => {
  const expected = window.__frozenLines.join('\n');
  const got = window.__copied.length > 5 ? window.__copied[5] : '';
  return { exact: got === expected,
           fb: document.getElementById('feedback').textContent };
})()""")
    check("select: copy-all copies the frozen buffer exactly",
          res["exact"] and "frozen buffer" in res["fb"], res)

    # Clipboard failure surfaces honestly.
    ws.evaluate(r"""
(() => {
  window.__origWrite = navigator.clipboard.writeText;
  navigator.clipboard.writeText = () => Promise.reject(new Error('denied'));
  document.execCommand = () => false;
  document.getElementById('selectCopyAll').click();
  return true;
})()""")
    time.sleep(0.5)
    res = ws.evaluate(r"""
(() => {
  navigator.clipboard.writeText = window.__origWrite;
  if (window.__origExec) document.execCommand = window.__origExec;
  return { err: document.getElementById('error').textContent };
})()""")
    check("copy: clipboard failure is reported, not faked", "Copy failed" in res["err"], res)

    # Exit: live rendering + Follow resume, draft preserved.
    ws.evaluate("document.getElementById('selectExit').click()")
    time.sleep(1.5)
    res = ws.evaluate(r"""
(() => {
  const t = document.getElementById('terminal');
  const m = t.textContent.match(/STREAM-LINE-(\d+)/g) || [];
  const last = m.length ? Number(m[m.length - 1].split('-')[2]) : -1;
  return { barHidden: document.getElementById('selectBar').classList.contains('hidden'),
           selectLines: t.querySelectorAll('.select-line').length,
           lastNum: last,
           atBottom: t.scrollHeight - t.scrollTop - t.clientHeight < 80,
           draft: document.getElementById('prompt').value };
})()""")
    check("select: exit resumes live follow output, draft kept",
          res["barHidden"] and res["selectLines"] == 0 and res["lastNum"] > frozen["maxNum"]
          and res["atBottom"] and res["draft"] == "draft-keep-me", res)

    # No horizontal overflow at phone widths (portrait + landscape).
    overflow_bad = []
    for width, height in [(320, 568), (375, 667), (390, 844), (430, 932), (844, 390)]:
        ws.call("Emulation.setDeviceMetricsOverride",
                {"width": width, "height": height, "deviceScaleFactor": 2, "mobile": True})
        time.sleep(0.4)
        geo = ws.evaluate("(() => ({ sw: document.documentElement.scrollWidth,"
                          " iw: window.innerWidth }))()")
        if geo["sw"] > geo["iw"] + 1:
            overflow_bad.append((width, geo))
    ws.call("Emulation.clearDeviceMetricsOverride")
    check("layout: no horizontal overflow at 320/375/390/430 + landscape",
          not overflow_bad, overflow_bad)

    # Fixed bars: header and composer stay anchored/visible even after a
    # programmatic scroll attempt (the iOS rubber-band failure mode).
    ws.evaluate("window.scrollTo(0, 400); true")
    time.sleep(0.4)
    geo = ws.evaluate(r"""
(() => {
  const h = document.querySelector('header').getBoundingClientRect();
  const c = document.getElementById('composer').getBoundingClientRect();
  return { hTop: h.top, hHeight: h.height, cTop: c.top, cBottom: c.bottom,
           ih: window.innerHeight, scrollY: window.scrollY };
})()""")
    check("bars: header and composer fixed and visible in session view",
          geo["hTop"] >= 0 and geo["hHeight"] > 0 and geo["cTop"] < geo["ih"]
          and geo["cBottom"] <= geo["ih"] + 1, geo)

    # Session switch clears frozen selection state.
    menu_click("selectCopy")
    time.sleep(0.3)
    ws.evaluate("document.getElementById('backBtn').click()")
    time.sleep(0.5)
    res = ws.evaluate(r"""(() => {
  const h = document.querySelector('header').getBoundingClientRect();
  return { barHidden: document.getElementById('selectBar').classList.contains('hidden'),
           hTop: h.top, hHeight: h.height };
})()""")
    reopened = wait_until(ws, """
(() => {
  const rows = Array.from(document.querySelectorAll('.session-row'));
  const row = rows.find((r) => r.textContent.includes('streamer'));
  if (row) { row.click(); return 'clicked'; }
  return null;
})()""")
    time.sleep(0.8)
    res2 = ws.evaluate(r"""
(() => {
  const t = document.getElementById('terminal');
  return { barHidden: document.getElementById('selectBar').classList.contains('hidden'),
           selectLines: t.querySelectorAll('.select-line').length,
           live: t.textContent.includes('STREAM-LINE-'),
           draft: document.getElementById('prompt').value };
})()""")
    check("select: session switch clears frozen state, no cross-session leak",
          res["barHidden"] and res["hTop"] >= 0 and res["hHeight"] > 0 and reopened is not None and res2["barHidden"]
          and res2["selectLines"] == 0 and res2["live"] and res2["draft"] == "draft-keep-me",
          (res, res2))

    # Revocation while selecting clears frozen state and shows guidance.
    menu_click("selectCopy")
    time.sleep(0.3)
    devices_out = subprocess.run([rc_bin, "devices"], env=env, check=True,
                                 capture_output=True, text=True).stdout
    dev_id = devices_out.splitlines()[1].split()[0]
    subprocess.run([rc_bin, "revoke", dev_id], env=env, check=True, capture_output=True)
    cleared = wait_until(ws, r"""
(() => {
  const bar = document.getElementById('selectBar');
  const t = document.getElementById('terminal');
  const msg = document.body.innerText.includes('expired or revoked');
  return !bar.classList.contains('hidden') ? null
    : (t.querySelectorAll('.select-line').length === 0 && msg ? true : null);
})()""", timeout=15)
    if not cleared:
        try:
            dbg = ws.evaluate(
                "JSON.stringify({barHidden: document.getElementById('selectBar').classList.contains('hidden'),"
                " selectLines: document.getElementById('terminal').querySelectorAll('.select-line').length,"
                " err: document.getElementById('error').textContent,"
                " dashErr: document.getElementById('dashError').textContent,"
                " status: document.getElementById('statusText').textContent,"
                " body: document.body.innerText.slice(0, 300)})")
            print("DEBUG revoke state:", dbg)
        except Exception as exc:  # diagnostics only
            print("DEBUG revoke failed:", exc)
    check("select: revocation clears frozen state with re-pair guidance", bool(cleared))

    # After revocation no retained snapshot may remain copyable, and
    # the session list / composer draft must be wiped (auth failure
    # clears all in-memory terminal state, not just the frozen view).
    ws.evaluate("(() => { window.__copied.length = 0; return true; })()")
    menu_click("copyBuffer")
    time.sleep(0.5)
    res = ws.evaluate("""(() => ({
      n: window.__copied.length,
      err: document.getElementById('error').textContent,
      fb: document.getElementById('feedback').textContent,
      listKids: document.getElementById('sessionList').childNodes.length,
      prompt: document.getElementById('prompt').value }))()""")
    check("revoke: copy actions find nothing after revocation",
          res["n"] == 0 and "Nothing to copy" in (res["err"] + res["fb"]), res)
    check("revoke: session list and draft cleared on auth failure",
          res["listKids"] == 0 and res["prompt"] == "", res)


def run_pop_e2e(tmp, repo, ws):
    """require_pop daemon paired through the real browser pair page."""
    env = isolated_env(tmp, sub="p-")
    os.makedirs(env["RC_HOME"], exist_ok=True)
    os.chmod(env["RC_HOME"], 0o700)
    port = free_port()
    base = "http://127.0.0.1:%d" % port
    rc_bin = os.path.join(tmp, "rc-pop")
    subprocess.run(["go", "build", "-trimpath", "-o", rc_bin, "."],
                   cwd=repo, env=env, check=True, capture_output=True)
    with open(os.path.join(env["RC_HOME"], "config.json"), "w") as f:
        json.dump({"listen": "127.0.0.1:%d" % port, "public_url": base,
                   "require_pop": True}, f)
    os.chmod(os.path.join(env["RC_HOME"], "config.json"), 0o600)
    subprocess.run([rc_bin, "run", "--name", "popfixture", "--detach", "--",
                    "/bin/sh", "-c", "echo POP-FIXTURE-MARKER; exec cat"],
                   env=env, check=True, capture_output=True)
    daemon = subprocess.Popen([rc_bin, "daemon"], env=env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.time() + 20
        up = False
        while time.time() < deadline:
            try:
                urllib.request.urlopen(base + "/", timeout=2)
                up = True
                break
            except urllib.error.HTTPError:
                up = True
                break
            except Exception:
                time.sleep(0.2)
        check("pop: require_pop daemon starts isolated", up)
        subprocess.run([rc_bin, "share", "popfixture"], env=env, check=True, capture_output=True)
        pair_out = subprocess.run([rc_bin, "pair"], env=env, check=True,
                                  capture_output=True, text=True).stdout
        pair_url = None
        for line in pair_out.splitlines():
            if "/pair/" in line and "#" in line:
                pair_url = line.strip()
        check("pop: pair link carries capability+secret+Mac pubkey fragment",
              bool(pair_url) and pair_url.count(".") >= 1, pair_out[:160])

        # Tampered Mac public key in the fragment (wrong Ed25519 key) must
        # hard-abort enrollment: no redirect, explicit mismatch error.
        secret_part = pair_url.split("#")[1].split(".")[0]
        bad_url = pair_url.split("#")[0] + "#" + secret_part + "." + ("A" * 43)
        ws.call("Network.clearBrowserCookies")
        ws.call("Page.navigate", {"url": bad_url})
        wait_until(ws, """
(() => { const s = document.getElementById('pairStatus');
  return s && s.textContent.includes('Device key') ? 'ready' : null; })()""", timeout=20)
        ws.evaluate("document.getElementById('enroll').click()")
        aborted = wait_until(ws, """
(() => { const e = document.getElementById('pairError');
  return e && e.textContent.includes('Mac identity signature mismatch') ? 'aborted' : null; })()""", timeout=20)
        check("pop: tampered Mac pubkey aborts enrollment", aborted == 'aborted', aborted)
        still_pair = ws.evaluate("location.pathname.startsWith('/pair')")
        check("pop: tampered enrollment does not redirect to app", bool(still_pair), still_pair)

        # Fresh pair link for the happy path (the tampered attempt consumed
        # the first enrollment server-side, filling the single-owner slot,
        # so the retry pairs with --replace).
        pair_out = subprocess.run([rc_bin, "pair", "--replace"], env=env, check=True,
                                  capture_output=True, text=True).stdout
        for line in pair_out.splitlines():
            if "/pair/" in line and "#" in line:
                pair_url = line.strip()
        ws.call("Network.clearBrowserCookies")
        ws.call("Page.navigate", {"url": pair_url})
        probe = wait_until(ws, """
(() => {
  const s = document.getElementById('pairStatus');
  const fp = document.getElementById('macFp');
  return s && s.textContent.includes('Device key supported') && fp && fp.textContent.includes('fingerprint')
    ? s.textContent : null;
})()""", timeout=20)
        check("pop: browser probe creates device key and shows Mac fingerprint", bool(probe), probe)
        ws.evaluate("document.getElementById('enroll').click()")
        landed = wait_until(ws, """
(() => {
  const rows = Array.from(document.querySelectorAll('.session-row'));
  const row = rows.find((r) => r.textContent.includes('popfixture'));
  if (row) { row.click(); return 'row'; }
  const t = document.getElementById('terminal');
  return t && t.textContent.includes('POP-FIXTURE-MARKER') ? 'shown' : null;
})()""", timeout=25)
        if not landed:
            try:
                dbg = ws.evaluate(
                    "JSON.stringify({url: location.href,"
                    " err: (document.getElementById('pairError') || {}).textContent,"
                    " status: (document.getElementById('pairStatus') || {}).textContent,"
                    " dashErr: (document.getElementById('dashError') || {}).textContent,"
                    " body: document.body.innerText.slice(0, 400)})")
                print("DEBUG pop landing:", dbg)
                devs = subprocess.run([rc_bin, "devices"], env=env, capture_output=True, text=True).stdout
                print("DEBUG pop devices:", devs[:300])
            except Exception as exc:
                print("DEBUG pop failed:", exc)
        check("pop: browser pairing lands on signed dashboard+session", landed is not None)
        shown = wait_until(ws, "(() => { const t = document.getElementById('terminal');"
                               " return t && t.textContent.includes('POP-FIXTURE-MARKER'); })()")
        check("pop: signed snapshot+stream render fixture output", bool(shown))

        # Browser Send under PoP: signed paste + keys over the
        # percent-encoded session URL must reach the pane (regression for
        # the decoded-vs-encoded canonical path mismatch).
        ws.evaluate("""(() => { const p = document.getElementById('prompt');
          p.value = 'echo POP-SEND-MARKER';
          p.dispatchEvent(new Event('input', { bubbles: true }));
          document.getElementById('send').click(); return true; })()""")
        sent = wait_until(ws, "(() => { const t = document.getElementById('terminal');"
                              " return t && t.textContent.includes('POP-SEND-MARKER'); })()")
        check("pop: browser Send (signed paste+enter) reaches pane", bool(sent))

        cookies = ws.call("Network.getAllCookies")["result"]["cookies"]
        token = next((c["value"] for c in cookies if c["name"] == "rc_session"), "")
        check("pop: enrollment issued device cookie", bool(token))
        def raw_get(path, cookie):
            req = urllib.request.Request(base + path, headers={"Cookie": "rc_session=" + cookie})
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return resp.status
            except urllib.error.HTTPError as e:
                return e.code
        check("pop: stolen cookie alone is rejected (no key, no access)",
              raw_get("/api/sessions", token) == 401)
        check("pop: challenge bootstrap still requires only the cookie",
              raw_get("/api/challenge", token) == 200)

        # Lost device key (cookie intact, IndexedDB cleared): PoP-required
        # 401 guidance, distinct from revocation below.
        ws.call("Storage.clearDataForOrigin", {"origin": base, "storageTypes": "indexeddb"})
        ws.call("Page.navigate", {"url": base + "/"})
        lost = wait_until(ws, "document.body.innerText.includes('lost its device key')", timeout=15)
        check("pop: cleared device key surfaces lost-key guidance", bool(lost))

        devices_out = subprocess.run([rc_bin, "devices"], env=env, check=True,
                                     capture_output=True, text=True).stdout
        # Last device: the happy-path enrollment (the tampered attempt also
        # created a device server-side earlier in the list).
        dev_id = devices_out.splitlines()[-1].split()[0]
        subprocess.run([rc_bin, "revoke", dev_id], env=env, check=True, capture_output=True)
        ws.evaluate("(() => { const m = document.getElementById('overflowMenu');"
                    " if (m.classList.contains('hidden')) document.getElementById('menuBtn').click();"
                    " document.getElementById('menuRefresh').click(); return true; })()")
        revoked = wait_until(ws, "document.body.innerText.includes('Session expired or revoked')", timeout=15)
        check("pop: revocation surfaces expired/revoked guidance", bool(revoked))
    finally:
        daemon.terminate()
        try:
            daemon.wait(timeout=5)
        except Exception:
            daemon.kill()
        subprocess.run([rc_bin, "stop", "popfixture"], env=env, capture_output=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--parser-only", action="store_true")
    ap.add_argument("--keep-tmp", action="store_true")
    ap.add_argument("--chrome", default=None)
    args = ap.parse_args()
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    # Short /tmp prefix: keeper socket paths must fit sun_path (104B).
    tmp = tempfile.mkdtemp(prefix="rc-ansi-", dir="/tmp")
    chrome = http = None
    try:
        chrome, ws = start_chrome(find_chrome(args.chrome), tmp)
        run_parser_checks(ws)
        perf = ws.evaluate(PERF_JS_TMPL.replace('__PARSER_SECTION__', parser_section()))
        print("PERF old-pipeline median: %s ms (2000-line colored fixture, 5 runs)" % perf.get("oldMs"))
        if "newMs" in perf:
            print("PERF single-pass median:   %s ms" % perf["newMs"])
        if not args.parser_only:
            port, token, stop, env, rc_bin = run_e2e(tmp, repo)
            try:
                if token:
                    run_e2e_browser_checks(ws, port, token)
                    run_stream_checks(ws, port, token, env, rc_bin)
                    run_pop_e2e(tmp, repo, ws)
            finally:
                stop()
    finally:
        if chrome:
            chrome.terminate()
            try:
                chrome.wait(timeout=5)
            except Exception:
                chrome.kill()
        if args.keep_tmp:
            print("kept tmp dir:", tmp)
        else:
            shutil.rmtree(tmp, ignore_errors=True)
    if FAILURES:
        print("RESULT: FAIL (%d): %s" % (len(FAILURES), ", ".join(FAILURES)))
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
