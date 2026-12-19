'use strict';

const form = document.getElementById('pairForm');
const statusEl = document.getElementById('pairStatus');
const errorEl = document.getElementById('pairError');
const macFpEl = document.getElementById('macFp');
// The single-use capability lives in the path (/pair/<capability>); read it
// before the fragment scrub below rewrites the address bar to plain /pair.
const capMatch = window.location.pathname.match(/^\/pair\/([^/]+)/);
const cap = capMatch ? capMatch[1] : '';

const KEY_DB = 'rc-device-key';
const KEY_STORE = 'keys';
const KEY_ID = 'device';

function setStatus(msg, kind) {
  statusEl.textContent = msg;
  statusEl.className = 'feedback' + (kind ? ' ' + kind : '');
}
function setErrorText(msg) { errorEl.textContent = msg; }

function b64uEncode(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}
function b64uDecode(s) {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

// The enrollment fragment carries "<secret>.<macPubkeyB64u>": the secret
// authenticates this one-time enrollment; the Mac public key (public by
// design) pins which Mac the phone is pairing with.
function parseFragment() {
  const raw = (window.location.hash || '').replace(/^#/, '');
  window.history.replaceState(window.history.state, document.title, '/pair');
  const dot = raw.indexOf('.');
  return {
    secret: dot >= 0 ? raw.slice(0, dot) : raw,
    macPub: dot >= 0 ? raw.slice(dot + 1) : '',
  };
}

function openKeyDB() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(KEY_DB, 1);
    req.onupgradeneeded = () => { req.result.createObjectStore(KEY_STORE); };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
function idbGet(db, id) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(KEY_STORE, 'readonly');
    const req = tx.objectStore(KEY_STORE).get(id);
    req.onsuccess = () => resolve(req.result || null);
    req.onerror = () => reject(req.error);
  });
}
function idbPut(db, id, value) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(KEY_STORE, 'readwrite');
    tx.objectStore(KEY_STORE).put(value, id);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

// Loads the stored device key pair, or generates and persistently stores a
// new non-extractable ECDSA P-256 pair. Returns {pair, pubkeyB64u} or null
// when WebCrypto/IndexedDB is unavailable (legacy cookie-only enrollment).
async function getOrCreateDeviceKey() {
  if (!window.crypto || !crypto.subtle || !window.indexedDB) return null;
  const db = await openKeyDB();
  const existing = await idbGet(db, KEY_ID);
  if (existing && existing.privateKey && existing.publicKey) {
    const spki = await crypto.subtle.exportKey('spki', existing.publicKey);
    return { record: existing, pubkeyB64u: b64uEncode(spki), db };
  }
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const record = { privateKey: pair.privateKey, publicKey: pair.publicKey, deviceID: '' };
  await idbPut(db, KEY_ID, record);
  const spki = await crypto.subtle.exportKey('spki', pair.publicKey);
  return { record, pubkeyB64u: b64uEncode(spki), db };
}

async function showMacFingerprint(macPubB64u) {
  if (!macPubB64u) return;
  try {
    const raw = b64uDecode(macPubB64u);
    const digest = await crypto.subtle.digest('SHA-256', raw);
    const hexs = Array.from(new Uint8Array(digest).slice(0, 8))
      .map((b) => b.toString(16).padStart(2, '0')).join('');
    const grouped = hexs.match(/.{4}/g).join('-');
    macFpEl.textContent = 'Mac identity fingerprint: ' + grouped +
      ' (must match your Mac terminal)';
  } catch (_) {
    macFpEl.textContent = 'Mac identity fingerprint unavailable on this browser.';
  }
}

(async () => {
  const { secret, macPub } = parseFragment();
  if (!secret) {
    setErrorText('Missing enrollment code. Open the one-time link printed by rc pair on the Mac.');
    document.getElementById('enroll').disabled = true;
    return;
  }
  showMacFingerprint(macPub);
  // Capability probe: exercise WebCrypto + IndexedDB key storage up front so
  // an unsupported browser fails with a clear message, not mid-enroll.
  let deviceKey = null;
  try {
    deviceKey = await getOrCreateDeviceKey();
    setStatus(deviceKey
      ? 'Device key supported: a signing key was created for proof of possession.'
      : 'Device key unsupported on this browser; enrolling cookie-only (server may require proof of possession).',
      deviceKey ? 'ok' : 'warn');
  } catch (err) {
    setStatus('Device key could not be stored on this browser (' + (err && err.name ? err.name : 'error') +
      '); enrolling cookie-only (server may require proof of possession).', 'warn');
  }

  let pendingAckRedirect = false;
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (pendingAckRedirect) {
      window.location.replace('/');
      return;
    }
    const btn = document.getElementById('enroll');
    const nameEl = document.getElementById('deviceName');
    const name = (nameEl.value || 'Device').trim() || 'Device';
    btn.disabled = true;
    setErrorText('');
    setStatus('Enrolling\u2026');
    try {
      const payload = { code: secret, name };
      if (deviceKey) payload.pubkey = deviceKey.pubkeyB64u;
      const res = await fetch('/enroll/' + encodeURIComponent(cap), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-RC-CSRF': '1' },
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        setErrorText('Enrollment failed. The link may have expired or already been used; run rc pair on the Mac for a fresh one.');
        btn.disabled = false;
        return;
      }
      const body = await res.json().catch(() => ({}));
      const verdict = await checkEnrollSignature(macPub, res, body, deviceKey ? deviceKey.pubkeyB64u : '', cap);
      if (verdict === 'bad') {
        setErrorText('Mac identity signature mismatch (the server did not prove it is the Mac from the QR code). Not continuing \u2014 run rc pair on the Mac again.');
        btn.disabled = false;
        return;
      }
      if (verdict === 'unsupported' && macPub) {
        // Persist the device ID before offering Continue: without it the
        // stored key can never sign (signPop needs the ID) and the device
        // would loop on lost-key guidance. Failure here is enrollment-
        // critical, exactly like the verified path below.
        try {
          const did = res.headers.get('X-RC-Device-Id');
          if (deviceKey && did) {
            deviceKey.record.deviceID = did;
            await idbPut(deviceKey.db, KEY_ID, deviceKey.record);
          } else if (deviceKey) {
            throw new Error('missing device id');
          }
        } catch (_) {
          setErrorText('Enrolled, but the device key record could not be saved in this browser. Run rc pair on the Mac and enroll again from this browser.');
          btn.disabled = false;
          return;
        }
        setStatus('Enrolled, but this browser cannot verify the Mac identity signature (Ed25519 unsupported here). Click “Continue anyway” to proceed over TLS without identity pinning.', 'warn');
        btn.textContent = 'Continue anyway';
        btn.disabled = false;
        pendingAckRedirect = true;
        return;
      }
      try {
        const did = res.headers.get('X-RC-Device-Id');
        if (deviceKey && did) {
          deviceKey.record.deviceID = did;
          await idbPut(deviceKey.db, KEY_ID, deviceKey.record);
        } else if (deviceKey) {
          throw new Error('missing device id');
        }
      } catch (_) {
        setErrorText('Enrolled, but the device key record could not be saved in this browser. Run rc pair on the Mac and enroll again from this browser.');
        btn.disabled = false;
        return;
      }
      window.location.replace('/');
    } catch (err) {
      setErrorText('Enrollment request failed. Check the connection and try again, or run rc pair on the Mac for a fresh link.');
      btn.disabled = false;
    }
  });
})();

// Verifies X-RC-Enroll-Sig against the QR-pinned Mac Ed25519 public key.
// The server returns expiresAtUnix in the enroll JSON body for this check.
// Fail-closed whenever a Mac key is pinned (the production QR path): a
// missing signature or a verification failure counts as 'bad'. The only
// 'unsupported' outcomes are a legacy fragment without a Mac key, or a
// browser whose WebCrypto lacks Ed25519 entirely (NotSupportedError) — a
// client capability an attacker cannot induce without already controlling
// the delivered JS, in which case no client-side check could help anyway.
async function checkEnrollSignature(macPubB64u, res, body, expectedPubkeyB64u, capability) {
  const sigB64u = res.headers.get('X-RC-Enroll-Sig');
  const deviceID = res.headers.get('X-RC-Device-Id');
  if (!macPubB64u) return 'unsupported';
  // Bind the response to this enrollment ceremony: the signed tuple must
  // name the device just created, echo the public key this browser
  // generated (not a substituted one), carry a future expiry, and cover
  // sha256(capability) so a captured response cannot be replayed into a
  // different enrollment.
  const nowSec = Math.floor(Date.now() / 1000);
  if (!sigB64u || !deviceID || !body || typeof body.expiresAtUnix !== 'number' ||
      body.expiresAtUnix <= nowSec || body.deviceId !== deviceID ||
      (body.pubkey || '') !== (expectedPubkeyB64u || '')) {
    return 'bad';
  }
  try {
    const pub = await crypto.subtle.importKey('raw', b64uDecode(macPubB64u),
      { name: 'Ed25519' }, false, ['verify']);
    const enc = new TextEncoder();
    const capDigest = await crypto.subtle.digest('SHA-256', enc.encode(capability || ''));
    const capHashHex = Array.from(new Uint8Array(capDigest)).map((b) => b.toString(16).padStart(2, '0')).join('');
    const canonical = 'rc-enroll-v1\n' + deviceID + '\n' + (body.pubkey || '') + '\n' + body.expiresAtUnix + '\n' + capHashHex;
    const digest = await crypto.subtle.digest('SHA-256', enc.encode(canonical));
    const ok = await crypto.subtle.verify('Ed25519', pub, b64uDecode(sigB64u), digest);
    return ok ? 'ok' : 'bad';
  } catch (e) {
    return e && e.name === 'NotSupportedError' ? 'unsupported' : 'bad';
  }
}
