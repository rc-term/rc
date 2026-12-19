#!/usr/bin/env python3
"""Optional dev-only browser regression test for the ANSI SGR renderer.

Not part of `make check` and not a runtime dependency: Python 3 stdlib plus
a locally installed Chrome/Chromium. It verifies the production parser in
web/app.js by extracting that exact code section and evaluating it in the
browser, then exercises the real daemon + private tmux end to end (styled
spans, hostile sequences rendered as inert text, no injected elements).

It runs fully isolated environments (temporary RC_HOME, TMUX_TMPDIR and
Chrome profile) and never touches live tmux servers, tunnels or devices.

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


def isolated_env(tmp, extra=None):
    env = dict(os.environ)
    env.pop("TMUX", None)
    env.pop("TMUX_PANE", None)
    env["TMUX_TMPDIR"] = os.path.join(tmp, "tmuxdir")
    env["RC_HOME"] = os.path.join(tmp, "rc-home")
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
    os.makedirs(env["TMUX_TMPDIR"], exist_ok=True)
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
    subprocess.run(["tmux", "new-session", "-d", "-s", "fixture", "-x", "208", "-y", "50"],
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
        subprocess.run([rc_bin, "attach", "fixture"], env=env, check=True, capture_output=True)
        subprocess.run(["tmux", "send-keys", "-t", "fixture", "cat " + fixture, "Enter"],
                       env=env, check=True, capture_output=True)
        time.sleep(0.6)

        pair_out = subprocess.run([rc_bin, "pair"], env=env, check=True,
                                  capture_output=True, text=True).stdout
        m = re.search(r"/pair/([^#\s]+)#([^\s]+)", pair_out)
        check("e2e: pair link issued", bool(m), pair_out[:200])
        capability, secret = m.group(1), m.group(2)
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
            subprocess.run(["tmux", "kill-server"], env=env, capture_output=True)

        return port, token, stop
    except Exception:
        daemon.terminate()
        try:
            daemon.wait(timeout=5)
        except Exception:
            daemon.kill()
        subprocess.run(["tmux", "kill-server"], env=env, capture_output=True)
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--parser-only", action="store_true")
    ap.add_argument("--keep-tmp", action="store_true")
    ap.add_argument("--chrome", default=None)
    args = ap.parse_args()
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    tmp = tempfile.mkdtemp(prefix="rc-ansi-test-")
    chrome = http = None
    try:
        chrome, ws = start_chrome(find_chrome(args.chrome), tmp)
        run_parser_checks(ws)
        perf = ws.evaluate(PERF_JS_TMPL.replace('__PARSER_SECTION__', parser_section()))
        print("PERF old-pipeline median: %s ms (2000-line colored fixture, 5 runs)" % perf.get("oldMs"))
        if "newMs" in perf:
            print("PERF single-pass median:   %s ms" % perf["newMs"])
        if not args.parser_only:
            port, token, stop = run_e2e(tmp, repo)
            try:
                if token:
                    run_e2e_browser_checks(ws, port, token)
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
