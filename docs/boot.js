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
//      lives only in memory and is scrubbed from the URL). Trust
//      transitions (first pin / relay change / Mac replacement) defer
//      the pin commit until the app confirms successful enrollment
//      redemption (__RC_COMMIT_PIN__), so a bogus/expired capability
//      never overwrites existing trusted state.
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
  // an abort rolls back all keys together. The compare runs
  // INSIDE the same transaction: current pins are re-read first,
  // and a write that would lower the bundle version, swap the
  // hash at the same version, or replace the pinned Mac identity
  // is refused (err.rcPinConflict) — a slow stale tab finishing
  // after a newer one can never roll the pins back.
  function pinPutAll(db, entries, expected, replaceMac) {
    return new Promise(function (resolve, reject) {
      var tx = db.transaction('kv', 'readwrite');
      var store = tx.objectStore('kv');
      var settled = false;
      function fail(e) { if (!settled) { settled = true; reject(e); } }
      function conflict() {
        var e = new Error('stale pin');
        e.rcPinConflict = true;
        fail(e);
      }
      tx.oncomplete = function () { if (!settled) { settled = true; resolve(); } };
      tx.onerror = function () { fail(tx.error); };
      tx.onabort = function () { fail(tx.error); };
      var cur = {};
      var keys = ['macPub', 'bundleVersion', 'bundleSha', 'relay', 'minVersion'];
      function getNext(i) {
        if (i >= keys.length) {
          // Compare-and-swap against THIS tab's boot-time
          // snapshot (delta5 D5-01): if another tab already
          // changed the pinned Mac or relay since this tab read
          // them, this tab is stale — refuse no matter what this
          // write intended, including a fingerprint-confirmed
          // replacement (replaceMac must not skip the CAS: a
          // stale replacement tab could otherwise overwrite a
          // NEWER Mac identity and roll back bundle pins).
          if (expected) {
            if ((cur.macPub || null) !== (expected.macPub || null)) { conflict(); return; }
            if ((cur.relay || null) !== (expected.relay || null)) { conflict(); return; }
            // Version/sha CAS too (delta6 D5-01 residual): a tab
            // whose snapshot predates another tab's bundle
            // upgrade on the SAME Mac/relay is equally stale —
            // its replacement must not roll the floor back.
            if ((cur.bundleVersion || 0) !== (expected.bundleVersion || 0)) { conflict(); return; }
            if ((cur.minVersion || 0) !== (expected.minVersion || 0)) { conflict(); return; }
            if ((cur.bundleSha || null) !== (expected.bundleSha || null)) { conflict(); return; }
          }
          // Mac-continuity guards (identity change, version
          // rollback, same-version bundle swap) are skipped
          // ONLY for an explicit, fingerprint-confirmed Mac
          // replacement via a fresh enrollment QR (replaceMac),
          // and only after the CAS above proves no other tab
          // moved the pin in the meantime.
          if (!replaceMac && cur.macPub && entries.macPub && cur.macPub !== entries.macPub) { conflict(); return; }
          var curVer = cur.bundleVersion || 0;
          if (!replaceMac && (entries.bundleVersion || 0) < curVer) { conflict(); return; }
          if (!replaceMac && (entries.bundleVersion || 0) === curVer && cur.bundleSha && entries.bundleSha && cur.bundleSha !== entries.bundleSha) { conflict(); return; }
          for (var k of Object.keys(entries)) { store.put(entries[k], k); }
          return;
        }
        var req = store.get(keys[i]);
        req.onsuccess = function () { cur[keys[i]] = req.result || null; getNext(i + 1); };
        req.onerror = function () { fail(req.error); };
      }
      getNext(0);
    });
  }
  // macFingerprint matches the Mac terminal display exactly:
  // first 8 bytes of SHA-256(public key), lowercase hex grouped
  // in 4s joined by '-'.
  async function macFingerprint(raw) {
    var d = new Uint8Array(await crypto.subtle.digest('SHA-256', raw));
    var h = hex(d.slice(0, 8));
    var parts = [];
    for (var i = 0; i < h.length; i += 4) parts.push(h.slice(i, i + 4));
    return parts.join('-');
  }
  // First-pin / relay-change confirmation. A fresh browser must
  // never import code selected entirely by an incoming link: the
  // user compares the fingerprint with the Mac terminal (rc pair
  // prints the same value) and taps Trust explicitly. All text
  // goes through textContent — link data is never HTML.
  function confirmFirstPin(fp, relay, replacing, oldFp, oldRelay, transition) {
    return new Promise(function (resolve) {
      if (!out) { resolve(false); return; }
      out.textContent = '';
      var t = document.createElement('div');
      t.textContent = (replacing
        ? 'This replaces the Mac paired with this browser. Trust this Mac? Compare this code with your Mac terminal (rc pair shows the same value) — they must match:'
        : 'Trust this Mac? Compare this code with your Mac terminal (rc pair shows the same value) — they must match:');
      var f = document.createElement('div');
      f.textContent = fp;
      var r = document.createElement('div');
      r.textContent = 'Relay: ' + relay;
      out.appendChild(t); out.appendChild(f); out.appendChild(r);
      // Transition (delta5 D5-04, delta6 D5-03): show what is
      // being replaced so the user can sanity-check it, and offer
      // an explicit Cancel that fails closed (nothing pinned).
      // Relay-only moves show the old relay too.
      if (transition && (oldFp || oldRelay)) {
        if (oldFp) {
          var o = document.createElement('div');
          o.textContent = 'Previously paired Mac: ' + oldFp;
          out.appendChild(o);
        }
        var orr = document.createElement('div');
        orr.textContent = 'Previously paired relay: ' + (oldRelay || '(none)');
        out.appendChild(orr);
      }
      var b = document.createElement('button');
      b.type = 'button';
      b.textContent = 'Trust this Mac and continue';
      b.addEventListener('click', function () { resolve(true); }, { once: true });
      var c = document.createElement('button');
      c.type = 'button';
      c.textContent = 'Cancel';
      c.addEventListener('click', function () { resolve(false); }, { once: true });
      out.appendChild(b); out.appendChild(c);
      try { b.focus(); } catch (_) {}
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
    // Mac replacement via a fresh enrollment QR: the QR is the
    // physical trust ceremony, so naming a different Mac in an
    // enrollment link replaces the pin — but only after the
    // manifest verifies against the NEW key and the user taps
    // Trust on the fingerprint confirmation below. A
    // non-enrollment link naming a different Mac is refused.
    var macChanged = !!(fragMac && storedMac && fragMac !== storedMac && enroll);
    if (fragMac && storedMac && fragMac !== storedMac && !enroll) {
      fail('This link names a different Mac than the one pinned here. To re-pair, scan the QR code shown by rc pair on your Mac.');
      return;
    }
    var macPubB64u = fragMac || storedMac;
    // A URL fragment is unauthenticated input. Relay moves are
    // honored ONLY on enrollment links (fresh QR from rc pair)
    // naming the SAME pinned Mac, and only after the explicit
    // confirmation below; a non-enrollment link can never
    // repoint a pinned device (refused above).
    var relayChanged = !!(storedRelay && fragRelay && fragRelayNorm !== storedRelayNorm);
    var relay = (relayChanged && enroll) ? fragRelay : (fragRelay || storedRelay);
    // First-ever pin: only an enrollment link (QR from rc pair)
    // may establish trust, and only after fingerprint
    // confirmation. A bare link on a fresh browser profile gets
    // nothing — no import of link-selected code, ever.
    var needConfirm = !storedMac || relayChanged || macChanged;
    if (!storedMac && !enroll) {
      fail('No Mac is paired with this browser yet, and this link is not a pairing link. On your Mac run: rc pair --qr — then scan the QR code with this phone.');
      return;
    }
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
    // On Mac replacement the old Mac's version pins must not
    // block the new Mac's bundle: the floor comes from the
    // enrollment link alone.
    var floor = macChanged ? (fragMin || 0) : Math.max(storedMin || 0, fragMin || 0, storedVer || 0);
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
    // Bound the body BEFORE reading it: a hostile relay must not
    // be able to exhaust phone memory with an oversized stream.
    var manLen = parseInt(manRes.headers.get('content-length') || '0', 10);
    if (manLen > 65536) {
      fail('The bundle manifest has an unexpected size. Refusing to load.');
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
    if (!macChanged && man.version === storedVer && storedSha && man.sha256 !== storedSha) {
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
      fail('Bundle signature verification failed: this Mac identity does not match the pinned key. Refusing to load. If your Mac identity changed, scan the pairing QR code from your Mac (rc pair --qr) to re-pair.');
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
    var appLen = parseInt(appRes.headers.get('content-length') || '0', 10);
    if (appLen > 2097152) {
      fail('The app bundle has an unexpected size. Refusing to load.');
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
    // First pin (or relay change): explicit user confirmation
    // against the Mac-terminal fingerprint BEFORE anything is
    // pinned or imported. The signature above proves the bundle
    // matches the LINK's key — this step proves the link's key
    // is the Mac the user intended.
    if (needConfirm) {
      var fp = await macFingerprint(macPubRaw);
      var oldFp = null;
      if (macChanged && storedMac) {
        try { oldFp = await macFingerprint(b64uDecode(storedMac)); } catch (_) { oldFp = null; }
      }
      if (!(await confirmFirstPin(fp, relay, macChanged, oldFp, storedRelay, macChanged || relayChanged))) {
        fail('Not trusted. If this was unexpected, ignore the link. To pair, scan the QR code shown by rc pair on your Mac.');
        return;
      }
    }
    // Recheck expiry immediately before pinning/executing: the
    // app download above may have taken arbitrarily long.
    if (man.expiresUnix <= Math.floor(Date.now() / 1000)) {
      fail('The bundle manifest has expired. Check that your Mac clock is correct, then reopen rc.');
      return;
    }
    // Verification passed. Pin persistence policy (delta5
    // D5-02/D5-03): a TRUST TRANSITION (first pin, relay change,
    // Mac replacement — exactly the needConfirm cases, all of
    // which arrive via enrollment links) must NOT commit the new
    // pin before the enrollment capability is actually redeemed:
    // manifest verification proves only that the new key signed
    // the bundle, never that cap/secret is live, unconsumed, or
    // issued by the user's Mac. The pinned records stay untouched
    // until the app reports enrollment success, at which point it
    // invokes window.__RC_COMMIT_PIN__ (CAS-committed here). A
    // failed/cancelled enrollment therefore corrupts nothing.
    // Non-transition loads (same Mac + relay, bundle upgrade)
    // keep pinning BEFORE import, so the version floor is durable
    // before newer code runs. Persistence failure REFUSES the
    // load: running unpinned is never acceptable.
    var pinEntries = {
      macPub: macPubB64u,
      relay: relay,
      minVersion: Math.max(floor, fragMin),
      bundleVersion: man.version,
      bundleSha: man.sha256,
    };
    var pinExpected = {
      macPub: storedMac, relay: storedRelay,
      bundleVersion: storedVer || 0, minVersion: storedMin || 0, bundleSha: storedSha,
    };
    if (needConfirm) {
      window.__RC_COMMIT_PIN__ = async function () {
        try {
          await pinPutAll(db, pinEntries, pinExpected, macChanged);
        } catch (e) {
          if (e && e.rcPinConflict) {
            // Idempotent success: another tab may have committed
            // this exact transition already (same Mac + relay).
            var curMac = await pinGet(db, 'macPub');
            var curRelay = await pinGet(db, 'relay');
            if (curMac === pinEntries.macPub && curRelay === pinEntries.relay) return;
          }
          throw e;
        }
      };
    } else {
      try {
        await pinPutAll(db, pinEntries, pinExpected, macChanged);
      } catch (e) {
        if (e && e.rcPinConflict) {
          fail('A newer trusted app was already pinned by another tab. Closing this tab and reopening rc uses it.');
        } else {
          fail('rc could not save its trust pins on this device (storage unavailable or full). Refusing to load unpinned — free space or disable private browsing, then reopen rc.');
        }
        return;
      }
    }
    // Final expiry recheck immediately before execution (the
    // pin transaction itself may have taken arbitrarily long).
    if (man.expiresUnix <= Math.floor(Date.now() / 1000)) {
      fail('The bundle manifest has expired. Check that your Mac clock is correct, then reopen rc.');
      return;
    }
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

