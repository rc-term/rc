(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const terminal = $('terminal');
  const prompt = $('prompt');
  const backBtn = $('backBtn');
  const dashboardView = $('dashboardView');
  const sessionView = $('sessionView');
  const sessionListEl = $('sessionList');
  const dashEmpty = $('dashEmpty');
  const dashErrorEl = $('dashError');
  const statusText = $('statusText');
  const dot = $('dot');
  const errorEl = $('error');
  const feedbackEl = $('feedback');
  const terminalMeta = $('menuInfo');
  const jumpBtn = $('jumpBtn');
  const menuBtn = $('menuBtn');
  const overflowMenu = $('overflowMenu');
  const headerTitle = $('headerTitle');
  const composerEl = $('composer');
  const readingToggleBtn = $('readingToggle');
  const menuRefreshBtn = $('menuRefresh');
  const selectBar = $('selectBar');
  const selectInfo = $('selectInfo');
  const staleBadge = $('staleBadge');
  const followBtn = $('follow');
  const wrapBtn = $('wrap');
  const newSessionBtn = $('newSessionBtn');
  const newSessionForm = $('newSessionForm');
  const newNameInput = $('newName');
  const newCwdInput = $('newCwd');
  const newCommandInput = $('newCommand');
  const newErrorEl = $('newError');
  const newCreateBtn = $('newCreate');
  const actionButtons = Array.from(document.querySelectorAll('.composer button'));

  let sessions = [];
  let currentId = null;
  let streamAbort = null;
  let popKey = null;
  let popDeviceID = '';
  let retryTimer = null;
  let retryDelay = 1000;
  let snapshotText = '';
  let snapshotPlain = '';
  let snapshotAnalysis = null;
  let selectMode = false;
  let frozenPlain = '';
  let frozenLines = [];
  let rangeStart = null;
  let rangeEnd = null;
  let bracketedPaste = false;
  let busy = false;
  let firstSnapshot = true;
  let followOutput = true;
  let pendingSnapshot = null;
  let selecting = false;
  let wrapOn = initialWrap();
  let fontSize = null;
  let view = 'dashboard';
  let viewGen = 0;
  let restoreScrollTop = null;
  let dashTimer = null;
  const viewState = new Map();

  function initialWrap() {
    return window.matchMedia('(max-width: 699px), (orientation: landscape) and (max-height: 520px)').matches;
  }

  function prefsFor(id) {
    if (!viewState.has(id)) {
      viewState.set(id, { draft: '', scrollTop: null, followOutput: true, wrapOn: initialWrap(), fontSize: null });
    }
    return viewState.get(id);
  }

  function saveViewState() {
    if (!currentId) return;
    const p = prefsFor(currentId);
    p.draft = prompt.value;
    p.scrollTop = terminal.scrollTop;
    p.followOutput = followOutput;
    p.wrapOn = wrapOn;
    p.fontSize = fontSize;
  }

  function savePrefsNow() {
    if (!currentId) return;
    const p = prefsFor(currentId);
    p.wrapOn = wrapOn;
    p.fontSize = fontSize;
    p.followOutput = followOutput;
  }

  function setStatus(text, kind) {
    statusText.textContent = text;
    dot.className = 'dot' + (kind ? ' ' + kind : '');
  }

  function setError(msg) {
    errorEl.textContent = msg || '';
  }

  function setFeedback(msg, kind) {
    feedbackEl.textContent = msg || '';
    feedbackEl.className = 'feedback' + (kind ? ' ' + kind : '');
  }

  function setStale(stale) {
    terminal.classList.toggle('stale', stale);
    staleBadge.classList.toggle('hidden', !stale);
  }

  function setBusy(value) {
    busy = value;
    for (const b of actionButtons) b.disabled = value;
    followBtn.disabled = false;
  }

  function updateFollowButton() {
    followBtn.setAttribute('aria-pressed', followOutput ? 'true' : 'false');
    followBtn.textContent = followOutput ? 'Follow: on' : 'Follow: off';
    updateJumpBtn();
  }

  function updateJumpBtn() {
    const scrollable = terminal.scrollHeight > terminal.clientHeight + 48;
    jumpBtn.classList.toggle('hidden', followOutput || !scrollable);
  }

  function applyWrap() {
    terminal.classList.toggle('nowrap', !wrapOn);
    wrapBtn.textContent = wrapOn ? 'Wrap: on' : 'Wrap: off';
    wrapBtn.setAttribute('aria-pressed', wrapOn ? 'true' : 'false');
    if (snapshotText && snapshotAnalysis && !selectMode) {
      const top = terminal.scrollTop;
      const stats = renderAnalysis(snapshotAnalysis, snapshotText);
      setScrollTop(followOutput ? lastContentScrollTop(stats) : top);
    }
  }

  function applyFont() {
    terminal.style.fontSize = fontSize ? fontSize + 'px' : '';
  }

  function isAtBottom() {
    return terminal.scrollHeight - terminal.scrollTop - terminal.clientHeight < 48;
  }

  let expectedScrollTop = null;
  let lastSetScrollAt = 0;
  let reconnectScrollTop = null;
  let lastResizeAt = 0;

  function setScrollTop(v) {
    expectedScrollTop = v;
    lastSetScrollAt = Date.now();
    terminal.scrollTop = v;
  }

  function lastContentScrollTop(stats) {
    // Use the real laid-out height (wrapped lines count multiple visual
    // rows), minus trailing blank rows from the capture padding.
    if (!stats || stats.trailing >= stats.total) return 0;
    const lh = parseFloat(getComputedStyle(terminal).lineHeight) || 17;
    return Math.max(0, terminal.scrollHeight - terminal.clientHeight - stats.trailing * lh);
  }

  // Renders one analyzed snapshot once (segments path) or via the legacy
  // string transform when the segment bound was exceeded; returns the
  // displayed line stats used for scroll positioning.
  function renderAnalysis(analysis, text) {
    const shown = displaySegments(analysis, wrapOn);
    if (shown) {
      renderSegments(shown);
      return segmentLineStats(shown);
    }
    const shownText = displayText(text);
    renderTerminal(shownText);
    return textLineStats(shownText);
  }

  function scrollToLastContent() {
    if (selectMode || !snapshotText || !snapshotAnalysis) return;
    const shown = displaySegments(snapshotAnalysis, wrapOn);
    const stats = shown ? segmentLineStats(shown) : textLineStats(displayText(snapshotText));
    setScrollTop(lastContentScrollTop(stats));
  }

  function newRequestId() {
    if (window.crypto && typeof window.crypto.randomUUID === 'function') {
      return window.crypto.randomUUID();
    }
    if (window.crypto && typeof window.crypto.getRandomValues === 'function') {
      const bytes = new Uint8Array(16);
      window.crypto.getRandomValues(bytes);
      let out = '';
      for (const b of bytes) out += b.toString(16).padStart(2, '0');
      return out;
    }
    return 'req-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 12);
  }

  // --- Device proof of possession -------------------------------------------
  // The paired device key (non-extractable ECDSA P-256 in IndexedDB, created
  // by the pair page) signs every API request over a server-issued
  // single-use challenge. A stolen cookie alone then cannot read or write.
  function b64uEncode(buf) {
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  function authFailureNotice(popRequired) {
    // The server sets X-RC-PoP-Required only when PoP is required for this
    // device and proof is missing/invalid (lost key, cleared storage, or a
    // signed request the server rejected). A revoked/expired device fails
    // cookie authentication earlier, without the header.
    if (popRequired) {
      return 'This browser lost its device key or it no longer matches the server (site storage cleared?). Re-pair this device from your Mac with rc pair.';
    }
    return 'Session expired or revoked. Re-pair this device from your Mac with rc pair, then reopen this page.';
  }

  async function loadDeviceKey() {
    try {
      if (!window.crypto || !crypto.subtle || !window.indexedDB) return null;
      const db = await new Promise((resolve, reject) => {
        const req = indexedDB.open('rc-device-key', 1);
        req.onupgradeneeded = () => { req.result.createObjectStore('keys'); };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      });
      const stored = await new Promise((resolve, reject) => {
        const req = db.transaction('keys', 'readonly').objectStore('keys').get('device');
        req.onsuccess = () => resolve(req.result || null);
        req.onerror = () => reject(req.error);
      });
      return stored && stored.privateKey ? stored : null;
    } catch (_) {
      return null;
    }
  }

  const popReady = loadDeviceKey().then((record) => {
    if (record) {
      popKey = record.privateKey;
      popDeviceID = record.deviceID || '';
    }
  });

  // The server binds the decoded request path plus the raw query string.
  // Callers pass the percent-encoded fetch URL (session IDs like "$0" arrive
  // as %240), so decode escapes in the path portion before signing; the
  // query portion stays raw, matching the server exactly.
  function popSignPath(p) {
    const q = p.indexOf('?');
    const head = q >= 0 ? p.slice(0, q) : p;
    const tail = q >= 0 ? p.slice(q) : '';
    try { return decodeURIComponent(head) + tail; } catch (_) { return p; }
  }

  async function signPop(path, method, bodyStr) {
    await popReady;
    if (!popKey || !popDeviceID) return null;
    const deviceID = popDeviceID;
    // Error taxonomy for callers:
    // - authRequired: the server rejected authentication (challenge 401) or
    //   the local key cannot sign. Callers tear down and show auth guidance.
    // - popTransport: transient challenge failure (429/503/network/garbage
    //   response). Callers must NOT fall through to an unsigned request.
    let chal;
    try {
      const chalRes = await fetch('/api/challenge');
      if (chalRes.status === 401) {
        const err = new Error('challenge unauthorized');
        err.authRequired = true;
        err.popRequired = chalRes.headers.get('X-RC-PoP-Required') === '1';
        throw err;
      }
      if (!chalRes.ok) {
        const err = new Error('challenge failed');
        err.popTransport = true;
        err.httpStatus = chalRes.status;
        throw err;
      }
      chal = await chalRes.json();
    } catch (err) {
      if (err && (err.popTransport || err.authRequired)) throw err;
      const wrapped = new Error('signing challenge failed');
      wrapped.popTransport = true;
      wrapped.cause = err;
      throw wrapped;
    }
    try {
      const enc = new TextEncoder();
      const bodyHashBuf = await crypto.subtle.digest('SHA-256', enc.encode(bodyStr || ''));
      const bodyHash = Array.from(new Uint8Array(bodyHashBuf)).map((b) => b.toString(16).padStart(2, '0')).join('');
      const canonical = 'rc-pop-v1\n' + method + '\n' + popSignPath(path) + '\n' + bodyHash + '\n' + deviceID + '\n' + chal.nonce + '\n' + chal.boot;
      const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, popKey, enc.encode(canonical));
      return {
        'X-RC-Pop-Nonce': chal.nonce,
        'X-RC-Pop-Boot': chal.boot,
        'X-RC-Pop-Sig': b64uEncode(sig),
      };
    } catch (err) {
      const wrapped = new Error('local signing failed');
      wrapped.authRequired = true;
      wrapped.popRequired = true;
      wrapped.cause = err;
      throw wrapped;
    }
  }

  async function api(path, options) {
    options = options || {};
    try {
      const popHeaders = await signPop(path, (options.method || 'GET').toUpperCase(), options.body || '');
      if (popHeaders) {
        options = Object.assign({}, options, {
          headers: Object.assign({}, options.headers || {}, popHeaders),
        });
      }
    } catch (err) {
      if (err && err.authRequired) {
        clearAuthState();
        setNotice(authFailureNotice(!!err.popRequired));
        throw new Error('Authentication required');
      }
      // A bound device that cannot obtain a challenge (429/503/network)
      // must not fall through to an unsigned request: that would 401 and
      // falsely report a lost device key. Surface a transient error; the
      // session and stream are left untouched.
      if (err && err.popTransport && popKey) {
        const e = new Error('Could not obtain a signing challenge from the server' +
          (err.httpStatus ? ' (HTTP ' + err.httpStatus + ')' : '') +
          '. Retrying shortly; your session was not touched.');
        if (err.httpStatus) e.httpStatus = err.httpStatus;
        throw e;
      }
      /* unsigned attempt; the server decides */
    }
    const res = await fetch(path, options);
    let data = null;
    if (res.status !== 204) {
      try { data = await res.json(); } catch (_) { /* ignore */ }
    }
    if (res.status === 401) {
      clearAuthState();
      setNotice(authFailureNotice(res.headers.get('X-RC-PoP-Required') === '1'));
      throw new Error('Authentication required');
    }
    if (!res.ok) {
      const msg = data && typeof data.error === 'string' ? data.error : 'HTTP ' + res.status;
      const err = new Error(msg);
      err.httpStatus = res.status;
      throw err;
    }
    return data;
  }

  function teardown() {
    if (streamAbort) {
      streamAbort.abort();
      streamAbort = null;
    }
    if (retryTimer) {
      clearTimeout(retryTimer);
      retryTimer = null;
    }
    stopDashPoll();
  }

  function scheduleRetry() {
    if (retryTimer) return;
    retryTimer = setTimeout(() => {
      retryTimer = null;
      refresh(true);
    }, retryDelay);
    retryDelay = Math.min(retryDelay * 2, 10000);
  }

  function hasTerminalSelection() {
    const sel = window.getSelection ? window.getSelection() : null;
    if (!sel || sel.isCollapsed || sel.rangeCount === 0) return false;
    return terminal.contains(sel.anchorNode) || terminal.contains(sel.focusNode);
  }

  function formatTime(ms) {
    if (!ms) return '';
    try {
      return new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    } catch (_) {
      return '';
    }
  }

  // --- Minimal safe ANSI SGR rendering -----------------------------------
  // Terminal output is untrusted: escape sequences are parsed into
  // validated style state and rendered with text nodes and element.style
  // only. Unsupported sequences (OSC, hyperlinks, clipboard operations,
  // cursor control) are dropped. The resulting DOM text contains no
  // escape bytes, so selection and copy operate on plain text as before.
  const ANSI_STD = ['#000000', '#cd3131', '#0dbc79', '#e5e510', '#2472c8', '#bc3fbc', '#11a8cd', '#e5e5e5'];
  const ANSI_BRIGHT = ['#666666', '#f14c4c', '#23d18b', '#f5f543', '#3b8eea', '#d670d6', '#29b8db', '#ffffff'];
  const ANSI_CUBE = [0, 95, 135, 175, 215, 255];
  const ANSI_MAX_SEGMENTS = 32768;
  const ANSI_DEF_FG = 'var(--term-text)';
  const ANSI_DEF_BG = 'var(--term-bg)';

  function ansiColor256(n) {
    if (n < 8) return ANSI_STD[n];
    if (n < 16) return ANSI_BRIGHT[n - 8];
    if (n < 232) {
      const v = n - 16;
      return 'rgb(' + ANSI_CUBE[Math.floor(v / 36)] + ',' + ANSI_CUBE[Math.floor((v % 36) / 6)] + ',' + ANSI_CUBE[v % 6] + ')';
    }
    const v = 8 + (n - 232) * 10;
    return 'rgb(' + v + ',' + v + ',' + v + ')';
  }

  function ansiDefaultStyle() {
    return { fg: null, bg: null, bold: false, dim: false, italic: false, underline: false, inverse: false };
  }

  function ansiStyleKey(st) {
    if (!st.fg && !st.bg && !st.bold && !st.dim && !st.italic && !st.underline && !st.inverse) return '';
    return [st.fg || '', st.bg || '', st.bold ? 1 : 0, st.dim ? 1 : 0, st.italic ? 1 : 0, st.underline ? 1 : 0, st.inverse ? 1 : 0].join('|');
  }

  function ansiApplySGR(st, paramStr) {
    const raw = paramStr === '' ? [0] : paramStr.split(';').map((p) => {
      const n = parseInt(p, 10);
      return Number.isFinite(n) ? n : 0;
    });
    for (let i = 0; i < raw.length; i++) {
      const code = raw[i];
      if (code === 0) Object.assign(st, ansiDefaultStyle());
      else if (code === 1) st.bold = true;
      else if (code === 2) st.dim = true;
      else if (code === 3) st.italic = true;
      else if (code === 4) st.underline = true;
      else if (code === 7) st.inverse = true;
      else if (code === 21) st.bold = false;
      else if (code === 22) { st.bold = false; st.dim = false; }
      else if (code === 23) st.italic = false;
      else if (code === 24) st.underline = false;
      else if (code === 27) st.inverse = false;
      else if (code >= 30 && code <= 37) st.fg = ANSI_STD[code - 30];
      else if (code === 39) st.fg = null;
      else if (code >= 40 && code <= 47) st.bg = ANSI_STD[code - 40];
      else if (code === 49) st.bg = null;
      else if (code >= 90 && code <= 97) st.fg = ANSI_BRIGHT[code - 90];
      else if (code >= 100 && code <= 107) st.bg = ANSI_BRIGHT[code - 100];
      else if (code === 38 || code === 48) {
        const mode = raw[i + 1];
        if (mode === 5 && i + 2 < raw.length) {
          const n = raw[i + 2];
          if (n >= 0 && n <= 255) {
            if (code === 38) st.fg = ansiColor256(n); else st.bg = ansiColor256(n);
          }
          i += 2;
        } else if (mode === 2 && i + 4 < raw.length) {
          const clamp = (v) => Math.max(0, Math.min(255, v | 0));
          const c = 'rgb(' + clamp(raw[i + 2]) + ',' + clamp(raw[i + 3]) + ',' + clamp(raw[i + 4]) + ')';
          if (code === 38) st.fg = c; else st.bg = c;
          i += 4;
        }
        // Malformed extended colors are ignored.
      }
      // All other codes are ignored.
    }
  }

  // Parses ANSI text into styled segments. Returns null when the segment
  // bound is exceeded so the caller can fall back to plain text.
  function parseANSIRuns(text) {
    const segments = [];
    const st = ansiDefaultStyle();
    let buf = '';
    let curKey = '';
    let i = 0;
    const n = text.length;
    const flush = () => {
      if (!buf) return;
      segments.push({ t: buf, key: curKey, style: curKey ? Object.assign({}, st) : null });
      buf = '';
    };
    while (i < n) {
      const ch = text[i];
      if (ch === '\x1b') {
        if (i + 1 >= n) break;
        const next = text[i + 1];
        if (next === '[') {
          let j = i + 2;
          while (j < n) {
            const c = text.charCodeAt(j);
            if (c >= 0x40 && c <= 0x7e) break;
            j++;
          }
          if (j >= n) break; // unterminated sequence: drop the rest
          if (text[j] === 'm') {
            // Compute the next style on a copy first: the buffered text
            // belongs to the current style and must be flushed with it
            // before the new style is committed.
            const nextStyle = Object.assign({}, st);
            ansiApplySGR(nextStyle, text.slice(i + 2, j));
            const after = ansiStyleKey(nextStyle);
            if (after !== curKey) {
              flush();
              Object.assign(st, nextStyle);
              curKey = after;
            }
          }
          i = j + 1;
        } else if (next === ']') {
          // OSC (hyperlinks, clipboard, titles): skip to BEL or ST.
          let j = i + 2;
          while (j < n && text[j] !== '\x07' && !(text[j] === '\x1b' && text[j + 1] === '\\')) j++;
          i = j < n ? (text[j] === '\x07' ? j + 1 : j + 2) : n;
        } else if (next === '(' || next === ')' || next === '*' || next === '+' || next === '#') {
          i += 3;
        } else {
          i += 2;
        }
        if (segments.length > ANSI_MAX_SEGMENTS) return null;
        continue;
      }
      const code = text.charCodeAt(i);
      if ((code < 0x20 && ch !== '\n' && ch !== '\t') || code === 0x7f) {
        i++;
        continue;
      }
      buf += ch;
      i++;
    }
    flush();
    return segments.length > ANSI_MAX_SEGMENTS ? null : segments;
  }

  function stripANSI(text) {
    if (text.indexOf('\x1b') < 0) {
      return text.replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '');
    }
    const segs = parseANSIRuns(text);
    if (!segs) {
      return text
        .replace(/\x1b\[[0-9;?]*[ -\/]*[@-~]/g, '')
        .replace(/\x1b\][^\x07\x1b]*(\x07|\x1b\\)/g, '')
        .replace(/\x1b[@-Z\\-_]/g, '')
        .replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '');
    }
    let out = '';
    for (const seg of segs) out += seg.t;
    return out;
  }

  // Single-pass snapshot analysis: one parseANSIRuns call derives both the
  // styled segments and the exact plain text used for copying, so a snapshot
  // is never re-parsed per line or again for rendering. When the segment
  // bound is exceeded, segments is null and the plain text comes from the
  // bounded regex fallback in stripANSI; callers then use the string path.
  function analyzeSnapshot(text) {
    const segs = parseANSIRuns(text);
    if (!segs) return { segments: null, plain: stripANSI(text) };
    return { segments: segs, plain: plainFromSegments(segs) };
  }

  function plainFromSegments(segs) {
    let out = '';
    for (const seg of segs) out += seg.t;
    return out;
  }

  function splitSegmentsIntoLines(segs) {
    const lines = [[]];
    for (const seg of segs) {
      const parts = seg.t.split('\n');
      for (let k = 0; k < parts.length; k++) {
        if (k > 0) lines.push([]);
        if (parts[k]) lines[lines.length - 1].push({ t: parts[k], key: seg.key, style: seg.style });
      }
    }
    return lines;
  }

  function truncateSegmentLine(pieces, maxVisible) {
    const out = [];
    let visible = 0;
    for (const p of pieces) {
      if (visible >= maxVisible) break;
      if (p.t.length <= maxVisible - visible) {
        out.push(p);
        visible += p.t.length;
      } else {
        out.push({ t: p.t.slice(0, maxVisible - visible), key: p.key, style: p.style });
        visible = maxVisible;
      }
    }
    while (out.length) {
      const last = out[out.length - 1];
      const trimmed = last.t.replace(/ +$/, '');
      if (trimmed === last.t) break;
      if (trimmed) {
        out[out.length - 1] = { t: trimmed, key: last.key, style: last.style };
        break;
      }
      out.pop();
    }
    out.push({ t: ' \u2026', key: '', style: null });
    return out;
  }

  // Display-only transform on already-parsed segments (wrap mode): collapse
  // runs of blank lines and clamp long decorative separators, mirroring
  // displayText. The analysis plain text (used for copying) is untouched.
  // Returns null when the analysis has no segments (string fallback path).
  function displaySegments(analysis, wrap) {
    if (!analysis || !analysis.segments) return null;
    if (!wrap) {
      return analysis.segments.map((s) => (s.t.indexOf('\t') >= 0
        ? { t: s.t.replace(/\t/g, '  '), key: s.key, style: s.style }
        : s));
    }
    const lines = splitSegmentsIntoLines(analysis.segments);
    const out = [];
    let blanks = 0;
    for (let li = 0; li < lines.length; li++) {
      const pieces = lines[li];
      let plain = '';
      for (const p of pieces) plain += p.t;
      if (li > 0) out.push({ t: '\n', key: '', style: null });
      if (/^\s*$/.test(plain)) {
        blanks += 1;
        if (blanks > 1) out.pop();
        else out.push.apply(out, pieces);
        continue;
      }
      blanks = 0;
      if (plain.length > 44 && /^\s*[-=_~*#+]{10,}\s*$/.test(plain)) {
        out.push.apply(out, truncateSegmentLine(pieces, 44));
      } else {
        out.push.apply(out, pieces);
      }
    }
    return out;
  }

  function segmentLineStats(segs) {
    const lines = splitSegmentsIntoLines(segs);
    let trailing = 0;
    for (let i = lines.length - 1; i >= 0; i--) {
      let blank = true;
      for (const p of lines[i]) {
        if (p.t.trim() !== '') { blank = false; break; }
      }
      if (!blank) break;
      trailing += 1;
    }
    return { trailing: trailing, total: lines.length };
  }

  function textLineStats(text) {
    const lines = text.split('\n');
    let trailing = 0;
    for (let i = lines.length - 1; i >= 0 && stripANSI(lines[i]).trim() === ''; i--) trailing++;
    return { trailing: trailing, total: lines.length };
  }

  function renderTerminal(raw) {
    if (raw.indexOf('\x1b') < 0) {
      terminal.textContent = raw;
      return;
    }
    const segs = parseANSIRuns(raw);
    if (!segs) {
      terminal.textContent = stripANSI(raw);
      return;
    }
    renderSegments(segs);
  }

  function renderSegments(segs) {
    const frag = document.createDocumentFragment();
    for (const seg of segs) {
      if (!seg.style) {
        frag.appendChild(document.createTextNode(seg.t));
        continue;
      }
      const st = seg.style;
      const el = document.createElement('span');
      let fg = st.fg || ANSI_DEF_FG;
      let bg = st.bg || ANSI_DEF_BG;
      if (st.inverse) { const tmp = fg; fg = bg; bg = tmp; }
      if (fg !== ANSI_DEF_FG || st.inverse) el.style.color = fg;
      if (bg !== ANSI_DEF_BG || st.inverse) el.style.backgroundColor = bg;
      if (st.bold) el.style.fontWeight = '700';
      if (st.dim) el.style.opacity = '0.62';
      if (st.italic) el.style.fontStyle = 'italic';
      if (st.underline) el.style.textDecoration = 'underline';
      el.textContent = seg.t;
      frag.appendChild(el);
    }
    terminal.replaceChildren(frag);
  }

  function truncateVisible(raw, maxVisible) {
    let out = '';
    let visible = 0;
    let sawEscape = false;
    let i = 0;
    while (i < raw.length && visible < maxVisible) {
      if (raw[i] === '\x1b' && i + 1 < raw.length) {
        if (raw[i + 1] === '[') {
          let j = i + 2;
          while (j < raw.length) {
            const c = raw.charCodeAt(j);
            if (c >= 0x40 && c <= 0x7e) break;
            j++;
          }
          if (j >= raw.length) break;
          out += raw.slice(i, j + 1);
          sawEscape = true;
          i = j + 1;
        } else {
          out += raw.slice(i, i + 2);
          sawEscape = true;
          i += 2;
        }
        continue;
      }
      out += raw[i];
      visible++;
      i++;
    }
    out = out.replace(/ +$/, '');
    if (sawEscape) out += '\x1b[0m';
    return out;
  }

  function displayText(text) {
    if (!wrapOn) return text.replace(/\t/g, '  ');
    // Display-only presentation (ANSI-aware): collapse runs of blank
    // lines and clamp long decorative separators. The raw snapshot is
    // preserved verbatim for copying and for the exact (no-wrap) view.
    const out = [];
    let blanks = 0;
    for (const line of text.split('\n')) {
      const plain = stripANSI(line);
      if (/^\s*$/.test(plain)) {
        blanks += 1;
        if (blanks <= 1) out.push(line);
        continue;
      }
      blanks = 0;
      if (plain.length > 44 && /^\s*[-=_~*#+]{10,}\s*$/.test(plain)) {
        out.push(truncateVisible(line, 44) + ' …');
      } else {
        out.push(line);
      }
    }
    return out.join('\n');
  }

  function applySnapshotNow(snap) {
    const text = typeof snap.text === 'string' ? snap.text : '';
    const oldTop = terminal.scrollTop;
    snapshotText = text;
    const analysis = analyzeSnapshot(text);
    snapshotAnalysis = analysis;
    snapshotPlain = analysis.plain;
    const stats = renderAnalysis(analysis, text);
    const bottomTop = lastContentScrollTop(stats);
    if (firstSnapshot) {
      if (reconnectScrollTop != null && !followOutput) {
        setScrollTop(reconnectScrollTop);
      } else {
        // Land on the last content line so trailing blank pane lines do
        // not push the latest output out of view.
        setScrollTop(bottomTop);
      }
      reconnectScrollTop = null;
      restoreScrollTop = null;
    } else if (followOutput) {
      setScrollTop(bottomTop);
    } else {
      setScrollTop(oldTop);
    }
    firstSnapshot = false;
    bracketedPaste = Boolean(snap.bracketedPaste);
    const dims = (snap.width || 0) + '×' + (snap.height || 0);
    const updated = formatTime(snap.updatedAt);
    terminalMeta.textContent = (snap.sessionName || '') + ' · ' + dims +
      (updated ? ' · updated ' + updated : '') +
      (snap.truncated ? ' · truncated' : '') +
      (bracketedPaste ? ' · paste' : '');
    setStale(false);
  }

  function flushPending() {
    if (!pendingSnapshot || selecting || hasTerminalSelection() || selectMode) return;
    if (!followOutput && !isAtBottom()) return;
    const snap = pendingSnapshot;
    pendingSnapshot = null;
    setFeedback('');
    applySnapshotNow(snap);
  }

  function applySnapshot(snap) {
    if (selectMode) {
      // Frozen for selection: keep only the latest snapshot queued; the
      // session/agent and server-side streaming are unaffected.
      pendingSnapshot = snap;
      return;
    }
    if (selecting || hasTerminalSelection()) {
      pendingSnapshot = snap;
      setFeedback('New output paused while text is selected.', 'warn');
      return;
    }
    if (!followOutput && !isAtBottom()) {
      pendingSnapshot = snap;
      setFeedback('New output paused while reading history. Scroll to the bottom or turn Follow on.', 'warn');
      return;
    }
    applySnapshotNow(snap);
  }

  document.addEventListener('selectionchange', () => {
    if (!hasTerminalSelection()) flushPending();
  });

  terminal.addEventListener('pointerdown', () => { selecting = true; });
  window.addEventListener('pointerup', () => { selecting = false; });
  window.addEventListener('pointercancel', () => { selecting = false; });

  terminal.addEventListener('scroll', () => {
    if (expectedScrollTop != null && Math.abs(terminal.scrollTop - expectedScrollTop) < 2) {
      expectedScrollTop = null;
      return;
    }
    if (expectedScrollTop != null && Date.now() - lastSetScrollAt < 350) {
      expectedScrollTop = null;
      return;
    }
    expectedScrollTop = null;
    if (Date.now() - lastResizeAt < 300) return;
    if (!isAtBottom()) {
      if (followOutput) {
        followOutput = false;
        updateFollowButton();
      }
      updateJumpBtn();
      return;
    }
    updateJumpBtn();
    flushPending();
  }, { passive: true });

  window.addEventListener('resize', () => {
    lastResizeAt = Date.now();
    if (followOutput && snapshotText) {
      scrollToLastContent();
    }
    updateJumpBtn();
  });

  function connect(id) {
    if (currentId === id) reconnectScrollTop = terminal.scrollTop;
    teardown();
    firstSnapshot = true;
    pendingSnapshot = null;
    bracketedPaste = false;
    snapshotText = '';
    snapshotPlain = '';
    snapshotAnalysis = null;
    clearSelectState();
    terminal.textContent = '';
    terminalMeta.textContent = 'Connecting…';
    setError('');
    setFeedback('');
    setStale(true);
    setStatus('connecting…', 'warn');

    const url = '/api/sessions/' + encodeURIComponent(id) + '/events';
    // Sign the URL being fetched; signPop canonicalizes it to the decoded
    // path the server binds.
    const signedPath = url;
    const ac = new AbortController();
    streamAbort = ac;
    const streamDead = () => streamAbort !== ac;
    const onStreamGone = (unavailable) => {
      if (streamDead()) return;
      teardown();
      setStale(true);
      if (unavailable) {
        setStatus('unavailable', 'err');
        setError('Session unavailable');
      } else {
        setStatus('reconnecting…', 'warn');
      }
      scheduleRetry();
    };
    const dispatchBlock = (block) => {
      let event = 'message';
      let data = '';
      const lines = block.split('\n');
      for (let i = 0; i < lines.length; i++) {
        if (lines[i].indexOf('event:') === 0) event = lines[i].slice(6).trim();
        else if (lines[i].indexOf('data:') === 0) data += (data ? '\n' : '') + lines[i].slice(5).replace(/^ /, '');
      }
      if (event === 'snapshot') {
        try {
          applySnapshot(JSON.parse(data));
        } catch (_) {
          setError('Invalid snapshot from server');
        }
      } else if (event === 'unavailable') {
        onStreamGone(true);
      }
    };
    // Authenticated fetch streaming replaces EventSource (which cannot send
    // proof-of-possession headers): same SSE wire format, signed open.
    (async () => {
      try {
        let headers = {};
        try {
          const popHeaders = await signPop(signedPath, 'GET', '');
          if (popHeaders) headers = popHeaders;
        } catch (err) {
          if (err && err.authRequired) {
            if (streamDead()) return;
            clearAuthState();
            setNotice(authFailureNotice(!!err.popRequired));
            return;
          }
          if (err && err.popTransport && popKey) {
            if (streamDead()) return;
            setStatus('reconnecting…', 'warn');
            setError('Could not obtain a signing challenge; retrying.');
            scheduleRetry();
            return;
          }
          /* unsigned attempt; the server decides */
        }
        const res = await fetch(url, { headers, signal: ac.signal });
        if (streamDead()) return;
        if (res.status === 401) {
          clearAuthState();
          setNotice(authFailureNotice(res.headers.get('X-RC-PoP-Required') === '1'));
          return;
        }
        if (!res.ok || !res.body) throw new Error('bad stream');
        retryDelay = 1000;
        setStatus('connected', 'ok');
        const reader = res.body.getReader();
        const dec = new TextDecoder();
        let buf = '';
        for (;;) {
          const chunk = await reader.read();
          if (chunk.done) break;
          buf += dec.decode(chunk.value, { stream: true });
          let idx;
          while ((idx = buf.indexOf('\n\n')) >= 0) {
            const block = buf.slice(0, idx);
            buf = buf.slice(idx + 2);
            dispatchBlock(block);
            if (streamDead()) return;
          }
        }
        onStreamGone(false);
      } catch (_) {
        if (streamDead()) return;
        onStreamGone(false);
      }
    })();
  }

  function activityLabel(s) {
    if (!s.lastActivity) return s.attached ? 'local attached' : '—';
    const sec = Math.max(0, Math.floor((Date.now() - s.lastActivity) / 1000));
    if (sec < 10) return 'active now';
    if (sec < 60) return sec + 's ago';
    const min = Math.floor(sec / 60);
    return min < 60 ? min + 'm ago' : Math.floor(min / 60) + 'h ago';
  }

  function renderDashboard() {
    sessionListEl.textContent = '';
    dashEmpty.classList.toggle('hidden', sessions.length > 0);
    for (const s of sessions) {
      const row = document.createElement('button');
      row.type = 'button';
      row.className = 'session-row';
      const dot = document.createElement('span');
      const recent = s.lastActivity && (Date.now() - s.lastActivity < 15000);
      dot.className = 'act-dot' + (recent ? ' recent' : '');
      const lines = document.createElement('span');
      lines.className = 'smeta-lines';
      const nameEl = document.createElement('span');
      nameEl.className = 'sname';
      nameEl.textContent = s.name;
      const cmdEl = document.createElement('span');
      cmdEl.className = 'scmd';
      cmdEl.textContent = s.currentCommand || '';
      lines.append(nameEl, cmdEl);
      const meta = document.createElement('span');
      meta.className = 'smeta';
      meta.textContent = activityLabel(s);
      row.append(dot, lines, meta);
      row.addEventListener('click', () => openSession(s.id));
      sessionListEl.appendChild(row);
    }
  }

  function startDashPoll() {
    if (dashTimer) return;
    dashTimer = setInterval(() => {
      if (!document.hidden && view === 'dashboard') refresh(false);
    }, 4000);
  }

  function stopDashPoll() {
    if (dashTimer) {
      clearInterval(dashTimer);
      dashTimer = null;
    }
  }

  function showView(v) {
    view = v;
    dashboardView.classList.toggle('hidden', v !== 'dashboard');
    sessionView.classList.toggle('hidden', v !== 'session');
    backBtn.classList.toggle('hidden', v !== 'session');
    menuBtn.classList.toggle('hidden', v !== 'session');
    if (overflowMenu) overflowMenu.classList.add('hidden');
    if (v === 'session') {
      const s = sessions.find((x) => x.id === currentId);
      headerTitle.textContent = (s && s.name) || 'Session';
    } else {
      headerTitle.textContent = 'rc';
    }
    if (v === 'dashboard') startDashPoll(); else stopDashPoll();
  }

  function setNotice(msg) {
    if (view === 'session') setError(msg);
    else dashErrorEl.textContent = msg;
  }

  function openSession(id) {
    saveViewState();
    viewGen++;
    const p = prefsFor(id);
    currentId = id;
    followOutput = true;
    wrapOn = p.wrapOn;
    fontSize = p.fontSize;
    restoreScrollTop = null;
    prompt.value = p.draft || '';
    autoGrow();
    applyWrap();
    applyFont();
    updateFollowButton();
    retryDelay = 1000;
    setError('');
    setFeedback('');
    showView('session');
    connect(id);
  }

  function closeSession(notice) {
    saveViewState();
    viewGen++;
    teardown();
    clearSelectState();
    currentId = null;
    showView('dashboard');
    dashErrorEl.textContent = notice || '';
    refresh(false);
  }

  async function refresh(forceReconnect) {
    let data;
    try {
      data = await api('/api/sessions');
    } catch (err) {
      if (err && err.message === 'Authentication required') return;
      setStatus('disconnected', 'err');
      if (view === 'dashboard') dashErrorEl.textContent = err.message;
      else setError(err.message);
      scheduleRetry();
      return;
    }
    sessions = Array.isArray(data.sessions) ? data.sessions : [];
    if (view === 'dashboard') {
      dashErrorEl.textContent = '';
      // Installed-build identity (which daemon binary serves us).
      // version already carries commit + built date (yyyy-mm-dd).
      const sv = $('serverVersion');
      if (sv && data.server && data.server.version) {
        sv.textContent = 'Installed rc ' + data.server.version;
      }
      renderDashboard();
      setStatus(sessions.length ? 'connected' : 'no shared sessions', sessions.length ? 'ok' : 'err');
      return;
    }
    if (!sessions.some((s) => s.id === currentId)) {
      setStatus('unavailable', 'err');
      closeSession('Session is no longer shared.');
      return;
    }
    if (forceReconnect || !streamAbort) {
      connect(currentId);
    }
  }

  backBtn.addEventListener('click', () => {
    if (busy) {
      setFeedback('Wait for sending to finish.', 'warn');
      return;
    }
    closeSession('');
  });

  menuRefreshBtn.addEventListener('click', () => {
    setError('');
    refresh(true);
    closeMenu();
  });

  function closeMenu() {
    overflowMenu.classList.add('hidden');
    menuBtn.setAttribute('aria-expanded', 'false');
  }

  menuBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    const open = overflowMenu.classList.toggle('hidden') === false;
    menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
  });
  overflowMenu.addEventListener('click', (e) => { e.stopPropagation(); });
  document.addEventListener('click', (e) => {
    if (!overflowMenu.classList.contains('hidden') && !overflowMenu.contains(e.target)) closeMenu();
  });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeMenu(); });

  jumpBtn.addEventListener('click', () => {
    if (!followOutput) {
      followOutput = true;
      updateFollowButton();
      savePrefsNow();
    }
    scrollToLastContent();
    flushPending();
  });

  readingToggleBtn.addEventListener('click', () => {
    const hidden = composerEl.classList.toggle('hidden');
    readingToggleBtn.setAttribute('aria-pressed', hidden ? 'true' : 'false');
    readingToggleBtn.textContent = hidden ? 'Show composer' : 'Hide composer';
    closeMenu();
  });

  followBtn.addEventListener('click', () => {
    followOutput = !followOutput;
    updateFollowButton();
    savePrefsNow();
    if (followOutput) {
      scrollToLastContent();
      flushPending();
    }
  });

  wrapBtn.addEventListener('click', () => {
    wrapOn = !wrapOn;
    applyWrap();
    savePrefsNow();
  });

  $('fontDown').addEventListener('click', () => {
    fontSize = Math.max(10, (fontSize || 13) - 1);
    applyFont();
    savePrefsNow();
  });

  $('fontUp').addEventListener('click', () => {
    fontSize = Math.min(18, (fontSize || 13) + 1);
    applyFont();
    savePrefsNow();
  });

  $('keysToggle').addEventListener('click', () => {
    const adv = $('advKeys');
    const nowHidden = adv.classList.toggle('hidden');
    $('keysToggle').setAttribute('aria-expanded', nowHidden ? 'false' : 'true');
  });

  // --- New session from the dashboard --------------------------------------
  // Creates a session on the Mac (folder + optional command, e.g.
  // "muse"; blank command starts the user's shell), shares it, then
  // opens it. All fields are optional: blank folder means the Mac
  // home directory, blank name is derived from folder/command.
  newSessionBtn.addEventListener('click', () => {
    newErrorEl.textContent = '';
    const nowHidden = newSessionForm.classList.toggle('hidden');
    if (!nowHidden) newCwdInput.focus();
  });

  $('newCancel').addEventListener('click', () => {
    newSessionForm.classList.add('hidden');
    newErrorEl.textContent = '';
  });

  newSessionForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (newCreateBtn.disabled) return;
    const payload = {};
    const name = newNameInput.value.trim();
    const cwd = newCwdInput.value.trim();
    const command = newCommandInput.value.trim();
    if (name) payload.name = name;
    if (cwd) payload.cwd = cwd;
    if (command) payload.command = command;
    newErrorEl.textContent = '';
    newCreateBtn.disabled = true;
    try {
      const r = await postInput('/api/sessions', payload, '');
      if (!r.ok || !r.data || !r.data.id) {
        newErrorEl.textContent = errorEl.textContent || dashErrorEl.textContent || 'Could not create the session.';
        return;
      }
      newSessionForm.classList.add('hidden');
      newNameInput.value = '';
      newCwdInput.value = '';
      newCommandInput.value = '';
      await refresh(false);
      openSession(r.data.id);
    } finally {
      newCreateBtn.disabled = false;
    }
  });

  function autoGrow() {
    prompt.style.height = 'auto';
    prompt.style.height = prompt.scrollHeight + 'px';
  }
  prompt.addEventListener('input', autoGrow);

  // The composer is position:fixed; keep main's bottom padding in sync with
  // its real height (collapsed, expanded, advanced keys, feedback text).
  if (window.ResizeObserver && composerEl) {
    new ResizeObserver(() => {
      document.documentElement.style.setProperty('--composer-h', composerEl.offsetHeight + 'px');
    }).observe(composerEl);
  }

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) refresh(false);
  });

  // Clipboard write with a bounded wait: iOS Safari can leave
  // writeText pending forever (and start rejecting it after a few
  // calls). The bound only limits how long failure feedback is
  // delayed; copyText tries the synchronous textarea copy first,
  // so this async write is only a backup.
  function clipboardWrite(text) {
    if (!navigator.clipboard || !navigator.clipboard.writeText) {
      return Promise.resolve(false);
    }
    let write;
    try {
      write = navigator.clipboard.writeText(text);
    } catch (_) {
      return Promise.resolve(false);
    }
    return Promise.race([
      Promise.resolve(write).then(() => true, () => false),
      new Promise((resolve) => { setTimeout(() => resolve(false), 3000); }),
    ]);
  }

  function copyText(text, doneMsg) {
    if (!text) {
      setError('Nothing to copy');
      return Promise.resolve(false);
    }
    // Synchronous textarea copy first, still inside the tap
    // handler: iOS Safari only honours execCommand('copy') during
    // the gesture itself, so deferring the fallback behind an
    // awaited or timed-out clipboard write loses the gesture
    // and every copy then fails there. When the synchronous copy
    // is unavailable the async clipboard write runs as backup;
    // invoked in this same task, its activation still covers it.
    let ok = false;
    try {
      ok = fallbackCopy(text);
    } catch (_) {
      ok = false;
    }
    if (ok) {
      setError('');
      setFeedback(doneMsg, 'ok');
      return Promise.resolve(true);
    }
    return clipboardWrite(text).then((wrote) => {
      if (!wrote) {
        setError('Copy failed');
        return false;
      }
      setError('');
      setFeedback(doneMsg, 'ok');
      return true;
    });
  }

  $('copyBuffer').addEventListener('click', async () => {
    closeMenu();
    const lines = snapshotPlain ? snapshotPlain.split('\n').length : 0;
    await copyText(snapshotPlain, 'Copied entire available buffer (' + lines + ' lines).');
  });

  $('copyLast').addEventListener('click', async () => {
    closeMenu();
    const lines = snapshotPlain ? snapshotPlain.split('\n') : [];
    if (lines.length <= 200) {
      await copyText(snapshotPlain, 'Copied entire available buffer (' + lines.length + ' lines).');
      return;
    }
    const start = lines.length - 200;
    await copyText(lines.slice(start).join('\n'),
      'Copied last 200 lines (' + (start + 1) + '\u2013' + lines.length + ' of ' + lines.length + ').');
  });

  // --- Copy-to-end mode (frozen snapshot) -----------------------------------
  // Freezes the current plain snapshot in memory and renders it as tappable
  // lines. Live SSE snapshots keep arriving but only queue as the latest
  // pending snapshot; the frozen DOM never mutates, so native long-press
  // selection and scrolling stay stable during streaming. Copy actions use
  // the exact frozen logical lines (no ANSI, no display wrapping). State is
  // cleared on session change, reconnect and auth failure.
  function clearSelectState() {
    selectMode = false;
    frozenPlain = '';
    frozenLines = [];
    rangeStart = null;
    rangeEnd = null;
    selectBar.classList.add('hidden');
    terminal.classList.remove('select-lines');
    terminal.textContent = '';
  }

  // Terminal auth failure (revocation or expiry): drop every copy
  // of terminal content and drafts still held in memory, and stop
  // polling so a revoked tab goes quiet. Copy actions afterwards
  // must find nothing left to copy.
  function clearAuthState() {
    teardown();
    clearSelectState();
    snapshotText = '';
    snapshotPlain = '';
    snapshotAnalysis = null;
    pendingSnapshot = null;
    sessions = [];
    viewState.clear();
    prompt.value = '';
    sessionListEl.textContent = '';
    terminalMeta.textContent = '';
  }

  function updateSelectInfo() {
    if (rangeStart === null) {
      selectInfo.textContent = 'Tap a line to select to the end';
    } else if (rangeEnd === null) {
      selectInfo.textContent = 'Line ' + (rangeStart + 1) + ' \u2014 tap end line';
    } else if (rangeEnd === frozenLines.length - 1) {
      selectInfo.textContent = 'Lines ' + (rangeStart + 1) + '\u2013end (' +
        (rangeEnd - rangeStart + 1) + ' lines) selected';
    } else {
      selectInfo.textContent = 'Lines ' + (rangeStart + 1) + '\u2013' + (rangeEnd + 1) + ' selected';
    }
  }

  function applyRangeClasses() {
    const kids = terminal.children;
    for (let i = 0; i < kids.length; i++) {
      const idx = Number(kids[i].dataset.line);
      kids[i].classList.toggle('range-start', idx === rangeStart);
      kids[i].classList.toggle('range-end', rangeEnd !== null && idx === rangeEnd);
      kids[i].classList.toggle('in-range',
        rangeStart !== null && rangeEnd !== null && idx > rangeStart && idx < rangeEnd);
    }
  }

  function enterSelectMode() {
    closeMenu();
    if (selectMode) return;
    if (!snapshotPlain) {
      setError('Nothing to copy yet');
      return;
    }
    selectMode = true;
    frozenPlain = snapshotPlain;
    frozenLines = frozenPlain.split('\n');
    rangeStart = null;
    rangeEnd = null;
    terminal.classList.add('select-lines');
    const frag = document.createDocumentFragment();
    frozenLines.forEach((line, i) => {
      const d = document.createElement('div');
      d.className = 'select-line';
      d.dataset.line = String(i);
      d.textContent = line === '' ? '\u00A0' : line;
      frag.appendChild(d);
    });
    terminal.replaceChildren(frag);
    selectBar.classList.remove('hidden');
    updateSelectInfo();
    setFeedback('Copy to end: live output is frozen here (the session keeps running). Tap a line to select from there to the end; tap again anywhere to move the start, or long-press text.', '');
    if (followOutput) terminal.scrollTop = terminal.scrollHeight;
  }

  function exitSelectMode() {
    if (!selectMode) return;
    clearSelectState();
    followOutput = true;
    updateFollowButton();
    savePrefsNow();
    if (pendingSnapshot && !hasTerminalSelection()) {
      const snap = pendingSnapshot;
      pendingSnapshot = null;
      applySnapshotNow(snap);
    } else {
      refresh(true);
    }
  }

  $('selectCopy').addEventListener('click', enterSelectMode);
  $('selectExit').addEventListener('click', exitSelectMode);
  $('selectCopyAll').addEventListener('click', async () => {
    if (!selectMode) return;
    await copyText(frozenPlain,
      'Copied entire frozen buffer (' + frozenLines.length + ' lines).');
  });
  $('selectCopyRange').addEventListener('click', async () => {
    if (!selectMode) return;
    if (rangeStart === null) {
      setFeedback('Tap a start line first.', 'warn');
      return;
    }
    const end = rangeEnd === null ? rangeStart : rangeEnd;
    const text = frozenLines.slice(rangeStart, end + 1).join('\n');
    await copyText(text,
      'Copied lines ' + (rangeStart + 1) + '\u2013' + (end + 1) + ' of ' + frozenLines.length + '.');
  });

  terminal.addEventListener('click', (e) => {
    if (!selectMode || !e.target.closest) return;
    const el = e.target.closest('.select-line');
    if (!el) return;
    const idx = Number(el.dataset.line);
    if (!Number.isInteger(idx)) return;
    // Copy-to-end, deliberately single-purpose: EVERY tap (wherever, however
    // often) sets start = tapped line and end = last line of the frozen
    // buffer. No range refinement state to get confused by: tap the recap
    // title once and Copy grabs title..latest; tap again anywhere and the
    // start simply moves, always to the end.
    rangeStart = idx;
    rangeEnd = frozenLines.length - 1;
    applyRangeClasses();
    updateSelectInfo();
  });

  // execCommand copy (clipboard API refused/hung/unavailable).
  // iOS Safari only copies from a textarea that is inside the
  // viewport and selected while focused, so pin it top-left with
  // a 16px font (smaller triggers focus zoom and a failed copy);
  // wrap="off" keeps a whole-buffer copy on one layout line
  // instead of reflowing the text through a narrow box.
  // Temporary: always removed, and focus returns to whatever
  // held it before the copy.
  function fallbackCopy(text) {
    const prevFocus = document.activeElement;
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.setAttribute('wrap', 'off');
    ta.style.position = 'fixed';
    ta.style.top = '0';
    ta.style.left = '0';
    ta.style.width = '200px';
    ta.style.height = '20px';
    ta.style.opacity = '0';
    ta.style.fontSize = '16px';
    document.body.appendChild(ta);
    let ok = false;
    try {
      try { ta.focus({ preventScroll: true }); } catch (_) { ta.focus(); }
      ta.select();
      ta.setSelectionRange(0, text.length);
      ok = document.execCommand('copy') === true;
    } finally {
      document.body.removeChild(ta);
      if (prevFocus && prevFocus !== ta && document.contains(prevFocus) && prevFocus.focus) {
        try { prevFocus.focus({ preventScroll: true }); } catch (_) { try { prevFocus.focus(); } catch (_) {} }
      }
    }
    return ok;
  }

  async function postInput(path, payload, successMsg) {
    const requestId = newRequestId();
    const bodyStr = JSON.stringify(payload);
    let res;
    try {
      const headers = {
        'Content-Type': 'application/json',
        'X-RC-CSRF': '1',
        'X-RC-Request-Id': requestId
      };
      try {
        const popHeaders = await signPop(path, 'POST', bodyStr);
        if (popHeaders) Object.assign(headers, popHeaders);
      } catch (err) {
        if (err && err.authRequired) {
          clearAuthState();
          setNotice(authFailureNotice(!!err.popRequired));
          return { ok: false, uncertain: false };
        }
        if (err && err.popTransport && popKey) {
          setError('Not sent: could not obtain a signing challenge from the server. Nothing was submitted — check the connection and retry.');
          return { ok: false };
        }
        /* unsigned attempt; the server decides */
      }
      res = await fetch(path, {
        method: 'POST',
        headers,
        body: bodyStr
      });
    } catch (_) {
      setError('Delivery uncertain — connection lost. Check the terminal before retrying; input was not auto-retried.');
      setFeedback('', '');
      return { ok: false, uncertain: true };
    }
    let data = null;
    try { data = await res.json(); } catch (_) { /* ignore */ }
    if (res.status === 401) {
      clearAuthState();
      setNotice(authFailureNotice(res.headers.get('X-RC-PoP-Required') === '1'));
      return { ok: false, uncertain: false };
    }
    if (!res.ok) {
      const msg = data && typeof data.error === 'string' ? data.error : ('HTTP ' + res.status);
      const uncertain = msg.includes('uncertain');
      setError(msg);
      setFeedback(uncertain ? 'Uncertain — check the terminal before resending.' : 'Rejected.', 'err');
      return { ok: false, uncertain };
    }
    setError('');
    setFeedback(data && data.duplicate ? successMsg + ' (duplicate ignored).' : successMsg, 'ok');
    return { ok: true, uncertain: false, data };
  }

  async function paste() {
    if (busy) return;
    const id = currentId;
    const gen = viewGen;
    if (!id) {
      setError('No session selected');
      return;
    }
    const text = prompt.value;
    if (!text) {
      setError('Type a message first');
      return;
    }
    if (text.includes('\n') && !bracketedPaste) {
      setError('Multiline paste refused: target has not enabled bracketed paste');
      return;
    }
    setBusy(true);
    setError('');
    setFeedback('Pasting…', '');
    try {
      const result = await postInput('/api/sessions/' + encodeURIComponent(id) + '/paste', { text },
        'Pasted without submitting.');
      if (result.ok && currentId === id && viewGen === gen && prompt.value === text) {
        prompt.value = '';
        autoGrow();
      }
    } finally {
      setBusy(false);
    }
  }

  async function sendKey(key) {
    if (busy || !currentId) return;
    const id = currentId;
    setBusy(true);
    setError('');
    setFeedback('Sending ' + key + '…', '');
    try {
      await postInput('/api/sessions/' + encodeURIComponent(id) + '/keys', { key }, 'Sent ' + key + '.');
    } finally {
      setBusy(false);
    }
  }

  // After a successful send the reader is taken to the latest
  // output row even if they had scrolled up into history (where
  // snapshots pause behind pendingSnapshot): re-enable follow,
  // flush the queued snapshot and land on the last content line.
  function goToLatest() {
    if (selectMode) {
      exitSelectMode();
      return;
    }
    followOutput = true;
    updateFollowButton();
    savePrefsNow();
    flushPending();
    scrollToLastContent();
  }

  async function send() {
    if (busy) return;
    const id = currentId;
    const gen = viewGen;
    if (!id) {
      setError('No session selected');
      return;
    }
    const text = prompt.value;
    if (!text) {
      setError('Type a message first');
      return;
    }
    if (text.includes('\n') && !bracketedPaste) {
      setError('Multiline paste refused: target has not enabled bracketed paste');
      return;
    }
    setBusy(true);
    setError('');
    setFeedback('Sending…', '');
    try {
      const p = await postInput('/api/sessions/' + encodeURIComponent(id) + '/paste', { text }, 'Pasting…');
      if (!p.ok) {
        setNotice(p.uncertain
          ? 'Paste delivery uncertain — Enter was not sent. Check the terminal before retrying.'
          : 'Paste failed; Enter was not sent.');
        setFeedback('', '');
        return;
      }
      if (currentId !== id || viewGen !== gen) {
        setNotice('Text was pasted into the previous session, but Enter was not sent because you switched sessions. Check that session before retrying.');
        setFeedback('', '');
        return;
      }
      if (prompt.value === text) {
        prompt.value = '';
        autoGrow();
      }
      const k = await postInput('/api/sessions/' + encodeURIComponent(id) + '/keys', { key: 'enter' }, 'Sent.');
      if (!k.ok) {
        setNotice(k.uncertain
          ? 'Text was pasted, but Enter delivery is uncertain. Check the terminal before retrying.'
          : 'Text was pasted, but Enter failed. Check the terminal before retrying.');
        setFeedback('', '');
      }
      if (currentId === id && viewGen === gen) goToLatest();
    } finally {
      setBusy(false);
    }
  }

  $('send').addEventListener('click', send);
  $('paste').addEventListener('click', paste);
  $('enter').addEventListener('click', () => sendKey('enter'));
  $('escape').addEventListener('click', () => sendKey('escape'));
  $('ctrlc').addEventListener('click', () => sendKey('ctrl-c'));
  $('tab').addEventListener('click', () => sendKey('tab'));
  $('up').addEventListener('click', () => sendKey('up'));
  $('down').addEventListener('click', () => sendKey('down'));
  $('left').addEventListener('click', () => sendKey('left'));
  $('right').addEventListener('click', () => sendKey('right'));

  updateFollowButton();
  applyWrap();
  applyFont();
  showView('dashboard');
  refresh(false);
})();
