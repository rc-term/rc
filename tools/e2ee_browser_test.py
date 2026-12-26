#!/usr/bin/env python3
"""Optional dev-only browser end-to-end test for the E2EE transport mode.

Not part of `make check` and not a runtime dependency: Python 3 stdlib,
a locally installed Chrome/Chromium, a freshly built rc binary, and
openssl (for a throwaway
self-signed certificate). It exercises the production path end to end:

  verifier origin (static, TLS) -> boot.js verifies the Mac-signed
  manifest/bundle served through an adversarial TLS relay proxy ->
  signed bundle imports -> Noise NN handshake + in-channel QR enrollment
  -> session list / snapshot / paste over the encrypted channel.

The relay proxy sits where Cloudflare Tunnel would: it terminates TLS,
sees only ciphertext after the handshake, rewrites Host like a tunnel,
and can be told to tamper with the bundle bytes (must be rejected).

Everything is isolated (temporary RC_HOME, Chrome profile); live
sessions, tunnels, DNS and credentials are never touched.

Usage:
    python3 tools/e2ee_browser_test.py [--keep-tmp] [--chrome PATH]

Exit code 0 means every check passed.
"""

import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

FAILURES = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else " :: " + str(detail)))
    if not ok:
        FAILURES.append(name)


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
            if opcode == 9:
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
         "--ignore-certificate-errors",
         "--host-resolver-rules=MAP rc.test 127.0.0.1,MAP rc2.test 127.0.0.1",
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


class RelayProxy:
    """TLS-terminating adversarial relay stand-in (the Cloudflare seat).

    Plain HTTP requests are fetched from the real daemon and re-served
    (with an optional one-byte bundle tamper). WebSocket upgrades are
    tunneled raw after rewriting Host to the bare public hostname, the
    way a tunnel preserves the public Host. The proxy logs nothing.
    """

    def __init__(self, daemon_port, cert, key, public_host="rc.test"):
        self.daemon_port = daemon_port
        self.public_host = public_host
        self.tamper = False
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(16)
        self.stop_flag = threading.Event()
        self.thread = threading.Thread(target=self._accept, daemon=True)

    def start(self):
        self.thread.start()

    def close(self):
        self.stop_flag.set()
        try:
            self.sock.close()
        except OSError:
            pass

    def _accept(self):
        while not self.stop_flag.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _read_headers(self, conn):
        buf = b""
        conn.settimeout(15)
        while b"\r\n\r\n" not in buf and len(buf) < 65536:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buf += chunk
        return buf

    def _handle(self, raw):
        try:
            conn = self.ctx.wrap_socket(raw, server_side=True)
        except (ssl.SSLError, OSError):
            try:
                raw.close()
            except OSError:
                pass
            return
        try:
            head = self._read_headers(conn)
            if not head:
                return
            first = head.split(b"\r\n", 1)[0].decode("latin1")
            parts = first.split(" ")
            path = parts[1] if len(parts) > 1 else "/"
            if b"upgrade: websocket" in head.lower():
                self._tunnel(conn, head)
            else:
                self._http(conn, path)
        except (ssl.SSLError, OSError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _http(self, conn, path):
        c = http.client.HTTPConnection("127.0.0.1", self.daemon_port, timeout=10)
        c.request("GET", path, headers={"Host": self.public_host})
        resp = c.getresponse()
        body = resp.read()
        c.close()
        if self.tamper and path.startswith("/bundle/app.js") and len(body) > 10:
            b = bytearray(body)
            b[len(b) // 2] ^= 0xFF
            body = bytes(b)
        reason = resp.reason or "OK"
        headers = ["HTTP/1.1 %d %s" % (resp.status, reason),
                   "Content-Type: " + (resp.getheader("Content-Type") or "application/octet-stream"),
                   "Cache-Control: " + (resp.getheader("Cache-Control") or "no-store"),
                   "Access-Control-Allow-Origin: *",
                   "Content-Length: %d" % len(body),
                   "Connection: close", "", ""]
        conn.sendall(("\r\n".join(headers)).encode() + body)

    def _tunnel(self, conn, head):
        upstream = socket.create_connection(("127.0.0.1", self.daemon_port), timeout=10)
        lines = head.split(b"\r\n")
        out = []
        for ln in lines:
            if ln.lower().startswith(b"host:"):
                out.append(("Host: " + self.public_host).encode())
            else:
                out.append(ln)
        upstream.sendall(b"\r\n".join(out))

        def pump(src, dst):
            try:
                src.settimeout(300)
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except (ssl.SSLError, OSError):
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t1 = threading.Thread(target=pump, args=(conn, upstream), daemon=True)
        t2 = threading.Thread(target=pump, args=(upstream, conn), daemon=True)
        t1.start()
        t2.start()
        t1.join(timeout=310)
        t2.join(timeout=310)
        try:
            upstream.close()
        except OSError:
            pass


def start_verifier_server(repo, cert, key):
    handler = lambda *a, **kw: SimpleHTTPRequestHandler(
        *a, directory=os.path.join(repo, "verifier"), **kw)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


def wait_for(ws, expr, timeout=30):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            last = ws.evaluate(expr)
        except Exception:
            last = None
        if last:
            return last
        time.sleep(0.4)
    return last


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep-tmp", action="store_true")
    ap.add_argument("--chrome", default=None)
    args = ap.parse_args()
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    # Short /tmp prefix: keeper socket paths must fit sun_path (104B).
    tmp = tempfile.mkdtemp(prefix="rc-e2ee-", dir="/tmp")
    env = dict(os.environ)
    env.pop("TMUX", None)
    env.pop("TMUX_PANE", None)
    env.pop("TMUX_TMPDIR", None)
    env["RC_HOME"] = os.path.join(tmp, "rc-home")
    os.makedirs(env["RC_HOME"], exist_ok=True)
    os.chmod(env["RC_HOME"], 0o700)
    chrome_bin = find_chrome(args.chrome)
    if not shutil.which("openssl"):
        raise SystemExit("openssl not found (needed for the throwaway test certificate)")

    cert = os.path.join(tmp, "cert.pem")
    key = os.path.join(tmp, "key.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-keyout", key, "-out", cert, "-days", "2", "-nodes",
                    "-subj", "/CN=127.0.0.1",
                    "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost"],
                   check=True, capture_output=True)

    rc_bin = os.path.join(tmp, "rc")
    subprocess.run(["go", "build", "-trimpath", "-o", rc_bin, "."], cwd=repo,
                   env=env, check=True, capture_output=True)

    daemon_port = free_port()   # E2EE ciphertext listener (loopback, plain HTTP)
    admin_port = free_port()    # local admin API for rc CLI
    verifier_srv, verifier_port = start_verifier_server(repo, cert, key)
    proxy = RelayProxy(daemon_port, cert, key)
    proxy.start()
    relay_port = proxy.port
    verifier_url = "https://127.0.0.1:%d" % verifier_port
    relay_url = "https://rc.test:%d" % relay_port

    with open(os.path.join(env["RC_HOME"], "config.json"), "w") as f:
        json.dump({"listen": "127.0.0.1:%d" % admin_port,
                   "e2ee_listen": "127.0.0.1:%d" % daemon_port,
                   "public_url": relay_url,
                   "public_hosts": ["rc.test"],
                   "require_pop": True,
                   "max_devices": 1,
                   "verifier_url": verifier_url}, f)
    os.chmod(os.path.join(env["RC_HOME"], "config.json"), 0o600)

    # Native keeper session: prints the marker, then echoes input
    # back (cat) so browser Send can be verified in the snapshot.
    subprocess.run([rc_bin, "run", "--name", "fixture", "--detach", "--",
                    "/bin/sh", "-c", "echo E2E2EE_OUTPUT_MARKER; exec cat"],
                   env=env, check=True, capture_output=True)

    log_path = os.path.join(tmp, "daemon.log")
    logf = open(log_path, "wb")
    daemon = subprocess.Popen([rc_bin, "daemon"], env=env, stdout=logf, stderr=logf)
    daemon2 = None
    proxy2 = None
    env2 = None
    log2 = None
    chrome_proc = None
    enroll_secret = ""
    canary_prompt = "echo E2E2EE_PASTE_CANARY"
    try:
        # The E2EE listener is exposure-gated: enable remote access
        # so the gated listener binds (read-write, finite TTL).
        # Retry briefly while the daemon finishes starting.
        on_ok = False
        for _ in range(50):
            r = subprocess.run([rc_bin, "on"], env=env,
                               capture_output=True, text=True)
            if r.returncode == 0:
                on_ok = True
                break
            time.sleep(0.2)
        check("e2e2ee: rc on enables exposure", on_ok)
        # Wait for the E2EE listener.
        deadline = time.time() + 20
        up = False
        while time.time() < deadline:
            try:
                s = socket.create_connection(("127.0.0.1", daemon_port), timeout=1)
                s.close()
                up = True
                break
            except OSError:
                time.sleep(0.2)
        check("e2e2ee: daemon E2EE listener up", up)
        if not up:
            print(open(log_path).read()[-2000:])
            return 1
        subprocess.run([rc_bin, "share", "fixture"], env=env, check=True, capture_output=True)

        pair_out = subprocess.run([rc_bin, "pair"], env=env, check=True,
                                  capture_output=True, text=True).stdout
        m = re.search(r"https://\S*#v=2&\S+", pair_out)
        check("e2e2ee: rc pair emits v2 verifier URL", bool(m), pair_out[:300])
        if not m:
            return 1
        pair_url = m.group(0)
        sm = re.search(r"[#&]secret=([^&]+)", pair_url)
        enroll_secret = sm.group(1) if sm else ""

        chrome_proc, ws = start_chrome(chrome_bin, tmp)
        ws.call("Page.navigate", {"url": pair_url})
        # First pin requires the explicit fingerprint confirmation
        # (H11): click Trust once the boot page asks for it.
        trust = wait_for(ws, "(() => { const b = document.querySelector('button');"
                             " return !!b && b.textContent.includes('Trust this Mac'); })()", 20)
        check("e2e2ee: first-pin fingerprint confirmation offered", bool(trust))
        if trust:
            ws.evaluate("(() => { const b = document.querySelector('button'); b.click(); return true; })()")
        got = wait_for(ws, "(() => { const el = document.getElementById('sessionList');"
                           " return el && el.textContent.includes('fixture'); })()", 40)
        if not got:
            try:
                dbg = ws.evaluate(
                    "JSON.stringify({url: location.href, hash: location.hash,"
                    " body: document.body ? document.body.innerText.slice(0, 500) : ''})")
                print("DEBUG state:", dbg)
                try:
                    print("DEBUG steps:", ws.evaluate("JSON.stringify(window.__dbg || [])"))
                except Exception as exc:
                    print("DEBUG steps failed:", exc)
            except Exception as exc:
                print("DEBUG failed:", exc)
            # Probe the raw WS upgrade separately: distinguishes
            # transport/proxy failures from handshake failures.
            rm = re.search(r"[#&]relay=([^&]+)", pair_url)
            if rm:
                import urllib.parse
                relay = urllib.parse.unquote(rm.group(1))
                wsurl = relay.replace("https://", "wss://").rstrip("/") + "/ws"
                try:
                    probe = ws.evaluate(
                        "new Promise((res) => { const w = new WebSocket(%s);"
                        " const to = setTimeout(() => res('timeout'), 5000);"
                        " w.onopen = () => { clearTimeout(to); res('open'); };"
                        " w.onerror = () => { clearTimeout(to); res('error'); };"
                        " w.onclose = (e) => { clearTimeout(to); res('close ' + e.code); }; })"
                        % json.dumps(wsurl))
                    print("DEBUG ws probe:", wsurl, "->", probe)
                except Exception as exc:
                    print("DEBUG ws probe failed:", exc)
            try:
                logf.flush()
                print("DEBUG daemon log tail:")
                print(open(log_path).read()[-1500:])
            except Exception:
                pass
        check("e2e2ee: verifier->bundle->NN enrollment lists shared session", bool(got))
        scrubbed = ws.evaluate("location.hash === ''")
        check("e2e2ee: URL fragment scrubbed after enrollment load", scrubbed is True)

        ws.evaluate("(() => { const r = document.querySelector('.session-row');"
                    " if (r) r.click(); return !!r; })()")
        got = wait_for(ws, "(() => { const t = document.getElementById('terminal');"
                           " return t && t.textContent.includes('E2E2EE_OUTPUT_MARKER'); })()", 20)
        check("e2e2ee: encrypted snapshot shows terminal output", bool(got))

        for wdt, hgt in ((320, 568), (375, 667)):
            ws.call("Emulation.setDeviceMetricsOverride",
                    {"width": wdt, "height": hgt, "deviceScaleFactor": 2, "mobile": True})
            time.sleep(0.6)
            ov = ws.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
            check("e2e2ee: no horizontal page overflow at %dpx" % wdt, ov is True)
        ws.call("Emulation.clearDeviceMetricsOverride")

        ws.evaluate("(() => { const p = document.getElementById('prompt');"
                    " p.value = %s; p.dispatchEvent(new Event('input', {bubbles: true}));"
                    " document.getElementById('send').click(); return true; })()"
                    % json.dumps(canary_prompt))
        # The pasted line is echoed by cat and streamed back over
        # the encrypted channel into the browser terminal.
        got = wait_for(ws, "(() => { const t = document.getElementById('terminal');"
                           " return t && t.textContent.includes('E2E2EE_PASTE_CANARY'); })()", 15)
        check("e2e2ee: Send (paste+enter) reaches the terminal", bool(got))

        # Adversarial relay: flip a bundle byte. The verifier must refuse.
        proxy.tamper = True
        ws.call("Page.navigate", {"url": verifier_url + "/"})
        got = wait_for(ws, "(() => { const o = document.getElementById('boot-out');"
                           " return o && o.textContent.includes('hash mismatch'); })()", 25)
        check("e2e2ee: tampered bundle rejected by verifier", bool(got))
        proxy.tamper = False
        ws.call("Page.navigate", {"url": verifier_url + "/"})
        got = wait_for(ws, "(() => { const el = document.getElementById('sessionList');"
                           " return el && el.textContent.includes('fixture'); })()", 25)
        check("e2e2ee: clean reload after tamper works (returning device)", bool(got))

        # Relay-hijack link: a non-enrollment URL fragment pointing a
        # pinned device at a different relay must be refused by the
        # verifier before any bundle loads through the attacker relay.
        hijack_url = verifier_url + "/#v=2&relay=https%3A%2F%2Fevil.example%3A8443"
        # Via about:blank: a fragment-only navigation is same-document
        # and would not re-run the verifier bootstrap.
        ws.call("Page.navigate", {"url": "about:blank"})
        ws.call("Page.navigate", {"url": hijack_url})
        got = wait_for(ws, "(() => { const o = document.getElementById('boot-out');"
                           " return o && o.textContent.includes('different relay'); })()", 25)
        check("e2e2ee: relay-hijack link rejected for pinned device", bool(got))
        ws.call("Page.navigate", {"url": verifier_url + "/"})
        got = wait_for(ws, "(() => { const el = document.getElementById('sessionList');"
                           " return el && el.textContent.includes('fixture'); })()", 25)
        check("e2e2ee: pinned relay reload works after hijack attempt", bool(got))

        # Enroll-link relay hijack (delta D-N2, delta6 D5-03): an
        # unverified role=enroll fragment naming the same Mac but
        # an attacker relay must not repoint the pinned relay.
        # Boot fetches the (signature-verified) manifest via the
        # fragment relay and demands Trust, but the relay PIN
        # commits only after a successful enrollment redemption
        # (deferred commit) — a fake cap/secret leaves it intact.
        # Serve the SAME daemon through a second proxy host so
        # the attacker relay actually delivers a valid signed
        # manifest (delta6 D5-03): boot reaches Trust and the
        # fake-cap enrollment runs end-to-end.
        hijack_proxy = RelayProxy(daemon_port, cert, key, public_host="rc.test")
        hijack_proxy.start()
        enroll_hijack_url = (verifier_url + "/#v=2&role=enroll&cap=fake&secret=fake"
                             "&relay=https%3A%2F%2Frc.test%3A" + str(hijack_proxy.port))
        ws.call("Page.navigate", {"url": "about:blank"})
        ws.call("Page.navigate", {"url": enroll_hijack_url})
        # Delta6 D5-03: actually drive the transition — if boot
        # reaches the Trust prompt (same Mac, relay change), tap
        # Trust and let the fake enrollment fail end-to-end. The
        # relay PIN must still not move (deferred commit); the
        # earlier version of this control navigated away before
        # boot finished and only proved DNS failure.
        prompted_hijack = wait_for(ws, "(() => document.body && (document.body.innerText.includes('Trust this Mac') || document.body.innerText.includes('Re-pair') || document.body.innerText.includes('failed')) )()", 25)
        check("e2e2ee: enroll-hijack link reaches a decision point (no silent repoint)", bool(prompted_hijack))
        if prompted_hijack:
            ws.evaluate("(() => { const bs = [...document.querySelectorAll('button')];"
                        " const b = bs.find(x => x.textContent.includes('Trust'));"
                        " if (b) b.click(); return !!b; })()")
            wait_for(ws, "(() => { const t = document.body ? document.body.innerText : '';"
                         " return t.includes('Re-pair') || t.includes('failed') || t.includes('expired'); })()", 25)
        # A clean subsequent launch must still load the pinned
        # relay and list sessions.
        ws.call("Page.navigate", {"url": "about:blank"})
        ws.call("Page.navigate", {"url": verifier_url + "/"})
        got = wait_for(ws, "(() => { const el = document.getElementById('sessionList');"
                           " return el && el.textContent.includes('fixture'); })()", 25)
        check("e2e2ee: enroll-link relay hijack does not repoint pinned device", bool(got))
        pin = ws.evaluate(
            "new Promise((res, rej) => { const r = indexedDB.open('rc-verifier', 1);"
            " r.onsuccess = () => { const g = r.result.transaction('kv')"
            ".objectStore('kv').get('relay');"
            " g.onsuccess = () => res(g.result || '');"
            " g.onerror = () => rej(g.error); }; r.onerror = () => rej(r.error); })")
        check("e2e2ee: relay pin unchanged after enroll hijack attempt",
              pin == relay_url, str(pin))
        hijack_proxy.close()

        # Revocation mid-session must cut access and clear the UI.
        dev_id = ws.evaluate(
            "new Promise((res, rej) => { const r = indexedDB.open('rc-device-key', 1);"
            " r.onsuccess = () => { const g = r.result.transaction('keys')"
            ".objectStore('keys').get('device');"
            " g.onsuccess = () => res(g.result ? g.result.deviceID : '');"
            " g.onerror = () => rej(g.error); }; r.onerror = () => rej(r.error); })")
        check("e2e2ee: device record persisted with ID", bool(dev_id), str(dev_id)[:80])
        if dev_id:
            subprocess.run([rc_bin, "revoke", dev_id], env=env, check=True, capture_output=True)
            got = wait_for(ws, "(() => document.body && document.body.innerText.includes('Re-pair'))()", 25)
            check("e2e2ee: revocation cuts the live session and prompts re-pair", bool(got))

            # Re-pair after revoke: a fresh QR enrollment link must
            # enroll a NEW device identity (the stored revoked record
            # must not take precedence over the enrollment capability)
            # and restore the session list.
            pair_out2 = subprocess.run([rc_bin, "pair"], env=env, check=True,
                                        capture_output=True, text=True).stdout
            m2 = re.search(r"https://\S*#v=2&\S+", pair_out2)
            check("e2e2ee: second rc pair emits v2 verifier URL", bool(m2), pair_out2[:300])
            if m2:
                # Full load required (see hijack note): fragment-only
                # navigation would not re-run enrollment.
                ws.call("Page.navigate", {"url": "about:blank"})
                ws.call("Page.navigate", {"url": m2.group(0)})
                got = wait_for(ws, "(() => { const el = document.getElementById('sessionList');"
                                   " return el && el.textContent.includes('fixture'); })()", 40)
                check("e2e2ee: re-pair after revoke enrolls and lists shared session", bool(got))
                dev_id2 = ws.evaluate(
                    "new Promise((res, rej) => { const r = indexedDB.open('rc-device-key', 1);"
                    " r.onsuccess = () => { const g = r.result.transaction('keys')"
                    ".objectStore('keys').get('device');"
                    " g.onsuccess = () => res(g.result ? g.result.deviceID : '');"
                    " g.onerror = () => rej(g.error); }; r.onerror = () => rej(r.error); })")
                check("e2e2ee: device identity rotated on re-pair",
                      bool(dev_id2) and dev_id2 != dev_id, str(dev_id2)[:80])

        # Mac replacement (delta4): a fresh enrollment QR from a
        # DIFFERENT Mac (second isolated daemon identity) must
        # replace the browser pin after fingerprint confirmation
        # — no manual site-data clearing.
        try:
            home2 = os.path.join(tmp, "rc-home2")
            os.makedirs(home2, exist_ok=True)
            os.chmod(home2, 0o700)
            env2 = dict(env)
            env2["RC_HOME"] = home2
            d2_port = free_port()
            a2_port = free_port()
            proxy2 = RelayProxy(d2_port, cert, key, public_host="rc2.test")
            proxy2.start()
            relay2_url = "https://rc2.test:%d" % proxy2.port
            with open(os.path.join(home2, "config.json"), "w") as f:
                json.dump({"listen": "127.0.0.1:%d" % a2_port,
                           "e2ee_listen": "127.0.0.1:%d" % d2_port,
                           "public_url": relay2_url,
                           "public_hosts": ["rc2.test"],
                           "require_pop": True,
                           "max_devices": 1,
                           "verifier_url": verifier_url}, f)
            os.chmod(os.path.join(home2, "config.json"), 0o600)
            subprocess.run([rc_bin, "run", "--name", "fixture2", "--detach", "--",
                            "/bin/sh", "-c", "exec cat"], env=env2, check=True, capture_output=True)
            log2 = open(os.path.join(tmp, "daemon2.log"), "wb")
            daemon2 = subprocess.Popen([rc_bin, "daemon"], env=env2, stdout=log2, stderr=log2)
            for _ in range(50):
                r = subprocess.run([rc_bin, "on"], env=env2, capture_output=True, text=True)
                if r.returncode == 0:
                    break
                time.sleep(0.2)
            check("e2e2ee: second Mac rc on succeeded", r.returncode == 0, r.stderr[:200])
            subprocess.run([rc_bin, "share", "fixture2"], env=env2, check=True, capture_output=True)
            pair3 = subprocess.run([rc_bin, "pair"], env=env2, check=True,
                                   capture_output=True, text=True).stdout
            m3 = re.search(r"https://\S*#v=2&\S+", pair3)
            check("e2e2ee: second Mac pair emits v2 verifier URL", bool(m3), pair3[:300])
            if m3:
                ws.call("Page.navigate", {"url": "about:blank"})
                ws.call("Page.navigate", {"url": m3.group(0)})
                trust2 = wait_for(ws, "(() => document.body && document.body.innerText.includes('replaces the Mac paired'))()", 25)
                if not trust2:
                    dbg2 = ws.evaluate(
                        "JSON.stringify({url: location.href,"
                        " body: document.body ? document.body.innerText.slice(0, 600) : ''})")
                    print("MAC-REPLACEMENT DEBUG:", dbg2)
                check("e2e2ee: new-Mac QR offers pin replacement confirmation", bool(trust2))
                # Delta5 D5-14: the confirmation must display the
                # NEW Mac's actual fingerprint (the value rc pair
                # prints on the Mac terminal).
                import urllib.parse as _up  # local import: name already used in this scope
                frag2 = dict(_up.parse_qsl(_up.urlparse(m3.group(0)).fragment))
                mac2_raw = base64.urlsafe_b64decode(frag2.get("mac", "") + "=" * (-len(frag2.get("mac", "")) % 4))
                fp2_hex = hashlib.sha256(mac2_raw).hexdigest()[:16]
                fp2 = "-".join(fp2_hex[i:i + 4] for i in range(0, 16, 4))
                shown = ws.evaluate("(() => document.body ? document.body.innerText : '')()") or ""
                check("e2e2ee: replacement prompt shows new Mac fingerprint", fp2 in shown, shown[:300])
                if trust2:
                    ws.evaluate("(() => { const bs = [...document.querySelectorAll('button')];"
                                " const b = bs.find(x => x.textContent.includes('Trust')) || bs[0];"
                                " if (b) b.click(); return !!b; })()")
                got2 = wait_for(ws, "(() => { const el = document.getElementById('sessionList');"
                                    " return el && el.textContent.includes('fixture2'); })()", 40)
                check("e2e2ee: fresh QR from a new Mac replaces pin and enrolls", bool(got2))
                # Delta5 D5-14: pin + device identity actually rotated.
                def read_pin():
                    raw = ws.evaluate(
                        "new Promise((res, rej) => { const r = indexedDB.open('rc-verifier', 1);"
                        " r.onsuccess = () => { const tx = r.result.transaction('kv'); const out = {};"
                        " let n = 0; for (const k of ['macPub', 'relay']) {"
                        " const g = tx.objectStore('kv').get(k);"
                        " g.onsuccess = () => { out[k] = g.result || '';"
                        " if (++n === 2) res(JSON.stringify(out)); };"
                        " g.onerror = () => rej(g.error); } }; r.onerror = () => rej(r.error); })")
                    return json.loads(raw)
                def read_device_id():
                    return ws.evaluate(
                        "new Promise((res, rej) => { const r = indexedDB.open('rc-device-key', 1);"
                        " r.onsuccess = () => { const g = r.result.transaction('keys')"
                        ".objectStore('keys').get('device');"
                        " g.onsuccess = () => res(g.result ? g.result.deviceID : '');"
                        " g.onerror = () => rej(g.error); }; r.onerror = () => rej(r.error); })")
                pin2 = read_pin()
                check("e2e2ee: pin rotated to new Mac identity and relay",
                      pin2.get("macPub") == frag2.get("mac") and "rc2.test" in pin2.get("relay", ""),
                      str(pin2)[:200])
                dev_id3 = read_device_id()
                check("e2e2ee: device identity rotated on Mac replacement",
                      bool(dev_id3) and dev_id3 != dev_id2 and dev_id2 != dev_id, str(dev_id3)[:80])
                # Delta5 negatives (D5-01/D5-02/D5-04 regressions):
                # (a) declining Trust leaves the Mac2 pin untouched.
                ws.call("Page.navigate", {"url": "about:blank"})
                ws.call("Page.navigate", {"url": m2.group(0)})
                declined = wait_for(ws, "(() => document.body && document.body.innerText.includes('replaces the Mac paired'))()", 25)
                check("e2e2ee: old-Mac QR re-offers replacement prompt", bool(declined))
                if declined:
                    ws.evaluate("(() => { const bs = [...document.querySelectorAll('button')];"
                                " const b = bs.find(x => x.textContent === 'Cancel');"
                                " if (b) b.click(); return !!b; })()")
                    wait_for(ws, "(() => document.body && document.body.innerText.includes('Not trusted'))()", 10)
                check("e2e2ee: declined Trust leaves pin unchanged",
                      read_pin().get("macPub") == frag2.get("mac"))
                # (b) bogus capability naming Mac1: Trust must NOT
                # overwrite the Mac2 pin or the enrolled device
                # record (deferred commit, delta5 D5-02).
                frag_bogus = dict(_up.parse_qsl(_up.urlparse(m2.group(0)).fragment))
                frag_bogus["cap"] = "boguscapboguscapboguscapboguscap"
                frag_bogus["secret"] = "bogussecretbogussecretbogussecretbogus"
                bogus_url = verifier_url + "/#" + _up.urlencode(frag_bogus)
                ws.call("Page.navigate", {"url": "about:blank"})
                ws.call("Page.navigate", {"url": bogus_url})
                prompted = wait_for(ws, "(() => document.body && document.body.innerText.includes('replaces the Mac paired'))()", 25)
                check("e2e2ee: bogus-cap Mac1 QR still prompts before any commit", bool(prompted))
                if prompted:
                    ws.evaluate("(() => { const bs = [...document.querySelectorAll('button')];"
                                " const b = bs.find(x => x.textContent.includes('Trust')) || bs[0];"
                                " if (b) b.click(); return !!b; })()")
                    wait_for(ws, "(() => { const t = document.body ? document.body.innerText : '';"
                                 " return t.includes('Re-pair') || t.includes('failed to start'); })()", 40)
                pin_after_bogus = read_pin()
                check("e2e2ee: bogus enrollment does not overwrite Mac2 pin",
                      pin_after_bogus.get("macPub") == frag2.get("mac"), str(pin_after_bogus)[:200])
                check("e2e2ee: bogus enrollment preserves enrolled device identity",
                      read_device_id() == dev_id3)
                # (c) non-enrollment link naming a different Mac refused.
                frag_plain = {k: v for k, v in frag_bogus.items() if k not in ("role", "cap", "secret")}
                plain_url = verifier_url + "/#" + _up.urlencode(frag_plain)
                ws.call("Page.navigate", {"url": "about:blank"})
                ws.call("Page.navigate", {"url": plain_url})
                # Both guards refuse pre-load; the relay guard is
                # checked first in boot.js, so either refusal text
                # proves the non-enrollment link went nowhere.
                refused = wait_for(ws, "(() => { const o = document.getElementById('boot-out');"
                                       " return o && (o.textContent.includes('different Mac')"
                                       " || o.textContent.includes('different relay')); })()", 25)
                check("e2e2ee: non-enrollment different-Mac link refused", bool(refused))
                check("e2e2ee: pin unchanged after non-enrollment refusal",
                      read_pin().get("macPub") == frag2.get("mac"))
        except Exception as ex:
            check("e2e2ee: Mac replacement flow", False, repr(ex))

        # Privacy canaries: terminal content and the enrollment secret
        # must never appear in RC-managed files or daemon logs.
        logf.flush()
        leaks = []
        needles = [b"E2E2EE_PASTE_CANARY", b"E2E2EE_OUTPUT_MARKER"]
        if enroll_secret:
            needles.append(enroll_secret.encode())
        for root, _dirs, files in os.walk(env["RC_HOME"]):
            for fn in files:
                p = os.path.join(root, fn)
                try:
                    data = open(p, "rb").read()
                except OSError:
                    continue
                for n in needles:
                    if n in data:
                        leaks.append(p)
        try:
            logdata = open(log_path, "rb").read()
        except OSError:
            logdata = b""
        for n in needles:
            if n in logdata:
                leaks.append("daemon.log")
        # Delta5 D5-14: the second Mac's home/log get the same scan.
        if env2 is not None:
            for root, _dirs, files in os.walk(env2["RC_HOME"]):
                for fn in files:
                    p = os.path.join(root, fn)
                    try:
                        data = open(p, "rb").read()
                    except OSError:
                        continue
                    for n in needles:
                        if n in data:
                            leaks.append(p)
            try:
                if log2 is not None:
                    log2.flush()
                log2data = open(os.path.join(tmp, "daemon2.log"), "rb").read()
            except OSError:
                log2data = b""
            for n in needles:
                if n in log2data:
                    leaks.append("daemon2.log")
        check("e2e2ee: no terminal content or enrollment secret in RC files/logs", not leaks, leaks)
    finally:
        if chrome_proc:
            chrome_proc.terminate()
            try:
                chrome_proc.wait(timeout=5)
            except Exception:
                chrome_proc.kill()
        daemon.terminate()
        try:
            daemon.wait(timeout=5)
        except Exception:
            daemon.kill()
        if daemon2 is not None:
            daemon2.terminate()
            try:
                daemon2.wait(timeout=5)
            except Exception:
                daemon2.kill()
            if env2 is not None:
                subprocess.run([rc_bin, "stop", "fixture2"], env=env2, capture_output=True)
            if proxy2 is not None:
                proxy2.close()
        if log2 is not None:
            try:
                log2.close()
            except Exception:
                pass
        logf.close()
        # Stop only this test's own keeper (exact session in the
        # isolated RC_HOME); never signal anything by name.
        subprocess.run([rc_bin, "stop", "fixture"], env=env, capture_output=True)
        proxy.close()
        verifier_srv.shutdown()
        if not args.keep_tmp:
            shutil.rmtree(tmp, ignore_errors=True)
        else:
            print("kept tmp:", tmp)
    print("FAILURES:", FAILURES if FAILURES else "none")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())


