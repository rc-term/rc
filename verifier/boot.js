// rc universal verifier — the ONLY trusted code on the phone.
//
// This file is intentionally tiny, stable, and auditable in minutes. It
// contains no per-user configuration and no secrets. It:
//   1. reads the pinned Mac identity (Ed25519 public key + relay URL +
//      minimum bundle version) from the URL fragment (QR enrollment) or
//      from its own IndexedDB pin store;
//   2. fetches the Mac-signed bundle manifest through the untrusted relay;
//   3. verifies the manifest signature, expiry, monotonic version
//      (>= stored floor), and the bundle SHA-256;
//   4. only then imports the verified bundle from an object URL and hands
//      it the configuration (including any enrollment capability, which
//      lives only in memory and is scrubbed from the URL).
//
// The relay can withhold or delay bytes (availability), but it cannot
// substitute the manifest or the bundle: both are signed by the pinned
// Mac key, and the hash binds manifest to bundle. A compromised relay
// therefore cannot inject executable code into this origin, read terminal
// plaintext (the bundle speaks Noise E2EE to the Mac), or impersonate
// either endpoint. This is supply-chain integrity, not remote
// attestation: the verifier proves the code it imported is the code the
// Mac signed; the Mac separately requires the enrolled device key for
// every sensitive operation.
(function () {
  'use strict';
  var out = document.getElementById('boot-out');
  function fail(msg) {
    if (out) out.textContent = 'rc — ' + msg;
    document.title = 'rc';
  }
  function b64uDecode(s) {
    var b = String(s).replace(/-/g, '+').replace(/_/g, '/');
    while (b.length % 4) b += '=';
    var bin = atob(b);
    var arr = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }
  function b64Decode(s) {
    var bin = atob(String(s));
    var arr = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }
  function hex(bytes) {
    var s = '';
    for (var i = 0; i < bytes.length; i++) s += ('0' + bytes[i].toString(16)).slice(-2);
    return s;
  }
  function openPins() {
    return new Promise(function (resolve, reject) {
      var req = indexedDB.open('rc-verifier', 1);
      req.onupgradeneeded = function () { req.result.createObjectStore('kv'); };
      req.onsuccess = function () { resolve(req.result); };
      req.onerror = function () { reject(req.error); };
    });
  }
  function pinGet(db, key) {
    return new Promise(function (resolve, reject) {
      var req = db.transaction('kv', 'readonly').objectStore('kv').get(key);
      req.onsuccess = function () { resolve(req.result || null); };
      req.onerror = function () { reject(req.error); };
    });
  }
  function pinPut(db, key, value) {
    return new Promise(function (resolve, reject) {
      var req = db.transaction('kv', 'readwrite').objectStore('kv').put(value, key);
      req.onsuccess = function () { resolve(); };
      req.onerror = function () { reject(req.error); };
    });
  }
  // pinPutAll writes every entry in ONE readwrite transaction so a
  // torn (bundleVersion, bundleSha) pair can never be persisted:
  // an abort rolls back all keys together.
  function pinPutAll(db, entries) {
    return new Promise(function (resolve, reject) {
      var tx = db.transaction('kv', 'readwrite');
      var store = tx.objectStore('kv');
      for (var k of Object.keys(entries)) { store.put(entries[k], k); }
      tx.oncomplete = function () { resolve(); };
      tx.onerror = function () { reject(tx.error); };
      tx.onabort = function () { reject(tx.error); };
    });
  }
  function parseFragment() {
    var frag = location.hash && location.hash[0] === '#'
      ? new URLSearchParams(location.hash.slice(1)) : null;
    return frag;
  }
  function scrubFragment() {
    try { history.replaceState(null, '', location.pathname + location.search); } catch (_) {}
  }
  var frag = parseFragment();
  var fragMac = frag && frag.get('mac') ? frag.get('mac') : null;
  var fragRelay = frag && frag.get('relay') ? frag.get('relay') : null;
  var fragMinRaw = frag ? parseInt(frag.get('min') || '0', 10) : 0;
  var fragMin = (isFinite(fragMinRaw) && fragMinRaw > 0) ? fragMinRaw : 0;
  var enroll = null;
  if (frag && frag.get('role') === 'enroll' && frag.get('cap') && frag.get('secret')) {
    enroll = { cap: frag.get('cap'), secret: frag.get('secret') };
  }
  scrubFragment();
  if (window.top !== window.self) {
    fail('Open rc directly (not embedded) to continue.');
    return;
  }
  if (!window.crypto || !crypto.subtle || !window.indexedDB) {
    fail('This browser lacks the cryptographic primitives rc requires. Please update Safari/Brave and try again.');
    return;
  }
  (async function boot() {
    var db = await openPins();
    var storedMac = await pinGet(db, 'macPub');
    var storedRelay = await pinGet(db, 'relay');
    var storedMin = (await pinGet(db, 'minVersion')) || 0;
    var storedVer = (await pinGet(db, 'bundleVersion')) || 0;
    var storedSha = await pinGet(db, 'bundleSha');
    // A non-enrollment link must not silently repoint a pinned device
    // at a different relay (the relay URL is only authenticated
    // indirectly — see SECURITY.md trust assumptions). Relay changes
    // arrive via fresh QR enrollment links.
    var storedRelayNorm = storedRelay ? storedRelay.replace(/\/+$/, '') : null;
    var fragRelayNorm = fragRelay ? fragRelay.replace(/\/+$/, '') : null;
    if (storedMac && storedRelay && fragRelay && fragRelayNorm !== storedRelayNorm && !enroll) {
      fail('This link points at a different relay than the one pinned on this device. If your tunnel address changed, re-pair from your Mac (rc pair --qr) and scan the new code.');
      return;
    }
    if (fragMac && storedMac && fragMac !== storedMac) {
      fail('This QR code pins a different Mac than the one already paired here. If you replaced your Mac, clear this site data first, then scan again.');
      return;
    }
    var macPubB64u = fragMac || storedMac;
    // A URL fragment is unauthenticated input: once a relay is
    // pinned, a differing fragment relay is ignored entirely
    // (even on enroll links, where role/cap/secret are equally
    // unverified until the Mac answers Flight 3) and the pin is
    // never overwritten from boot.js. Changing relay requires
    // clearing site data and re-pairing, like replacing the Mac.
    var relay = (storedRelay && fragRelay && fragRelayNorm !== storedRelayNorm)
      ? storedRelay : (fragRelay || storedRelay);
    if (!macPubB64u || !relay) {
      fail(enroll
        ? 'Enrollment link is incomplete. Scan the QR code shown by rc pair on your Mac.'
        : 'No Mac is paired with this browser yet. On your Mac run: rc pair --qr — then scan the QR code with this phone, add rc to your Home Screen, and open it from there.');
      return;
    }
    var macPubRaw;
    try { macPubRaw = b64uDecode(macPubB64u); } catch (_) { macPubRaw = new Uint8Array(0); }
    if (macPubRaw.length !== 32) {
      fail('The pinned Mac identity is corrupt. Clear this site data and pair again from your Mac.');
      return;
    }
    if (!/^https:\/\//.test(relay)) {
      fail('The configured relay URL is invalid.');
      return;
    }
    var relayBase = relay.replace(/\/+$/, '');
    var floor = Math.max(storedMin || 0, fragMin || 0, storedVer || 0);
    var manRes;
    try {
      manRes = await fetch(relayBase + '/bundle/manifest.json', {
        credentials: 'omit', redirect: 'error', cache: 'no-store', referrerPolicy: 'no-referrer',
      });
    } catch (_) {
      fail('Could not reach your Mac through the relay. Check that rc is running on the Mac and the tunnel is up (rc on), then reopen rc.');
      return;
    }
    if (!manRes.ok) {
      fail('Your Mac did not serve a bundle manifest (HTTP ' + manRes.status + '). Is rc running with E2EE enabled?');
      return;
    }
    var man;
    try { man = await manRes.json(); } catch (_) { man = null; }
    if (!man || typeof man.version !== 'number' || !Number.isInteger(man.version) || !(man.version >= 1)
      || typeof man.expiresUnix !== 'number' || !Number.isInteger(man.expiresUnix)
      || typeof man.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(man.sha256)
      || man.app !== 'app.js'
      || typeof man.sig !== 'string' || man.sig.length !== 88) {
      fail('The bundle manifest is malformed. Refusing to load.');
      return;
    }
    if (man.version < floor) {
      fail('Your Mac is offering an older app bundle (v' + man.version + ') than the minimum trusted here (v' + floor + '). Refusing to load. Update rc on your Mac.');
      return;
    }
    // Same-version freeze resistance: once a bundle hash is pinned
    // for this version, a relay replaying a different (older, still
    // signed) bundle of the same version must be refused.
    if (man.version === storedVer && storedSha && man.sha256 !== storedSha) {
      fail('Your Mac is offering a different app bundle (v' + man.version + ') than the one pinned on this device. Refusing to load. Update rc on your Mac and re-pair if needed.');
      return;
    }
    var nowSec = Math.floor(Date.now() / 1000);
    if (man.expiresUnix <= nowSec) {
      fail('The bundle manifest has expired. Check that your Mac clock is correct, then reopen rc.');
      return;
    }
    var canonical = 'rc-bundle-v1\n' + man.version + '\n' + man.expiresUnix + '\n' + man.sha256;
    var sigBytes;
    try { sigBytes = b64Decode(man.sig); } catch (_) { sigBytes = new Uint8Array(0); }
    if (sigBytes.length !== 64) {
      fail('The bundle manifest signature is malformed. Refusing to load.');
      return;
    }
    var macKey;
    try {
      macKey = await crypto.subtle.importKey('raw', macPubRaw, { name: 'Ed25519' }, false, ['verify']);
    } catch (_) {
      macKey = await crypto.subtle.importKey('raw', macPubRaw, { name: 'Ed25519' }, false, []);
    }
    var sigOk = false;
    try {
      sigOk = await crypto.subtle.verify({ name: 'Ed25519' }, macKey, sigBytes, new TextEncoder().encode(canonical));
    } catch (_) { sigOk = false; }
    if (!sigOk) {
      fail('Bundle signature verification failed: this Mac identity does not match the pinned key. Refusing to load. If you rotated your Mac identity, clear this site data and pair again.');
      return;
    }
    var appRes;
    try {
      appRes = await fetch(relayBase + '/bundle/app.js', {
        credentials: 'omit', redirect: 'error', cache: 'no-store', referrerPolicy: 'no-referrer',
      });
    } catch (_) {
      fail('Could not download the verified app bundle. Check the connection and reopen rc.');
      return;
    }
    if (!appRes.ok) {
      fail('Your Mac did not serve the app bundle (HTTP ' + appRes.status + ').');
      return;
    }
    var appBuf = await appRes.arrayBuffer();
    if (appBuf.byteLength === 0 || appBuf.byteLength > 2097152) {
      fail('The app bundle has an unexpected size. Refusing to load.');
      return;
    }
    var digest = new Uint8Array(await crypto.subtle.digest('SHA-256', appBuf));
    if (hex(digest) !== man.sha256) {
      fail('App bundle hash mismatch. Refusing to load.');
      return;
    }
    // Verification passed: persist pin + floor before importing, so a
    // later rollback or identity swap is rejected on the next load.
    try {
      await pinPutAll(db, {
        macPub: macPubB64u,
        relay: relay,
        minVersion: Math.max(floor, fragMin),
        bundleVersion: man.version,
        bundleSha: man.sha256,
      });
    } catch (_) { /* storage unavailable: still load this once, unpinned */ }
    window.__RC_CONFIG__ = {
      relay: relay,
      macEdPub: macPubB64u,
      bundleVersion: man.version,
      enroll: enroll,
    };
    var blob = new Blob([appBuf], { type: 'text/javascript' });
    var url = URL.createObjectURL(blob);
    try {
      await import(url);
    } catch (e) {
      fail('The verified app failed to start (' + (e && e.message ? e.message : 'error') + '). Update rc on your Mac and try again.');
      return;
    } finally {
      try { URL.revokeObjectURL(url); } catch (_) {}
    }
  })().catch(function () {
    fail('Something went wrong while verifying your Mac. Reopen rc; if it persists, re-pair from your Mac (rc pair --qr).');
  });
})();

