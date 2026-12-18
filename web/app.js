(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const terminal = $('terminal');
  const prompt = $('prompt');
  const sessionSelect = $('session');
  const statusText = $('statusText');
  const dot = $('dot');
  const errorEl = $('error');
  const feedbackEl = $('feedback');
  const terminalMeta = $('terminalMeta');
  const pasteMode = $('pasteMode');
  const staleBadge = $('staleBadge');
  const followBtn = $('follow');
  const wrapBtn = $('wrap');
  const actionButtons = Array.from(document.querySelectorAll('.composer button'));

  let sessions = [];
  let currentId = null;
  let source = null;
  let retryTimer = null;
  let retryDelay = 1000;
  let snapshotText = '';
  let bracketedPaste = false;
  let busy = false;
  let firstSnapshot = true;
  let followOutput = true;
  let pendingSnapshot = null;
  let selecting = false;
  let wrapOn = window.matchMedia('(max-width: 699px), (orientation: landscape) and (max-height: 520px)').matches;
  let recentRequestIds = [];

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
  }

  function applyWrap() {
    terminal.classList.toggle('nowrap', !wrapOn);
    wrapBtn.textContent = wrapOn ? 'Wrap: on' : 'Wrap: off';
    wrapBtn.setAttribute('aria-pressed', wrapOn ? 'true' : 'false');
  }

  function isAtBottom() {
    return terminal.scrollHeight - terminal.scrollTop - terminal.clientHeight < 48;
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

  async function api(path, options) {
    const res = await fetch(path, options);
    let data = null;
    if (res.status !== 204) {
      try { data = await res.json(); } catch (_) { /* ignore */ }
    }
    if (res.status === 401) {
      teardown();
      window.location.replace('/pair');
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
    if (source) {
      source.close();
      source = null;
    }
    if (retryTimer) {
      clearTimeout(retryTimer);
      retryTimer = null;
    }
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

  function applySnapshotNow(snap) {
    const text = typeof snap.text === 'string' ? snap.text : '';
    const atBottom = isAtBottom();
    const oldTop = terminal.scrollTop;
    snapshotText = text;
    terminal.textContent = text;
    if (firstSnapshot || (followOutput && atBottom)) {
      terminal.scrollTop = terminal.scrollHeight;
    } else {
      terminal.scrollTop = oldTop;
    }
    firstSnapshot = false;
    bracketedPaste = Boolean(snap.bracketedPaste);
    const dims = (snap.width || 0) + '×' + (snap.height || 0);
    const updated = formatTime(snap.updatedAt);
    terminalMeta.textContent = (snap.sessionName || '') + ' · ' + dims +
      (updated ? ' · updated ' + updated : '') +
      (snap.truncated ? ' · truncated' : '');
    pasteMode.textContent = bracketedPaste ? 'Paste: bracketed' : 'Paste: raw (single-line)';
    setStale(false);
  }

  function flushPending() {
    if (!pendingSnapshot || selecting || hasTerminalSelection()) return;
    if (!followOutput && !isAtBottom()) return;
    const snap = pendingSnapshot;
    pendingSnapshot = null;
    setFeedback('');
    applySnapshotNow(snap);
  }

  function applySnapshot(snap) {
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
    if (!isAtBottom()) {
      if (followOutput) {
        followOutput = false;
        updateFollowButton();
      }
      return;
    }
    flushPending();
  }, { passive: true });

  function connect(id) {
    teardown();
    firstSnapshot = true;
    pendingSnapshot = null;
    bracketedPaste = false;
    snapshotText = '';
    terminal.textContent = '';
    terminalMeta.textContent = 'Connecting…';
    pasteMode.textContent = '';
    setError('');
    setFeedback('');
    setStale(true);
    setStatus('connecting…', 'warn');

    const url = '/api/sessions/' + encodeURIComponent(id) + '/events';
    const es = new EventSource(url);
    source = es;
    es.onopen = () => {
      if (source !== es) return;
      retryDelay = 1000;
      setStatus('connected', 'ok');
    };
    es.addEventListener('snapshot', (event) => {
      if (source !== es) return;
      try {
        applySnapshot(JSON.parse(event.data));
      } catch (_) {
        setError('Invalid snapshot from server');
      }
    });
    es.addEventListener('unavailable', () => {
      if (source !== es) return;
      teardown();
      setStale(true);
      setStatus('unavailable', 'err');
      setError('Session unavailable');
      scheduleRetry();
    });
    es.onerror = () => {
      if (source !== es) return;
      teardown();
      setStale(true);
      setStatus('reconnecting…', 'warn');
      scheduleRetry();
    };
  }

  async function refresh(forceReconnect) {
    let data;
    try {
      data = await api('/api/sessions');
    } catch (err) {
      if (err && err.message === 'Authentication required') return;
      setStatus('disconnected', 'err');
      setError(err.message);
      scheduleRetry();
      return;
    }
    sessions = Array.isArray(data.sessions) ? data.sessions : [];
    const previousId = currentId;
    sessionSelect.textContent = '';
    for (const s of sessions) {
      const opt = document.createElement('option');
      opt.value = s.id;
      opt.textContent = s.name;
      sessionSelect.appendChild(opt);
    }
    if (sessions.length === 0) {
      teardown();
      currentId = null;
      snapshotText = '';
      terminal.textContent = '';
      terminalMeta.textContent = 'No shared sessions';
      pasteMode.textContent = '';
      setStale(true);
      setStatus('no shared sessions', 'err');
      return;
    }
    if (!currentId || !sessions.some((s) => s.id === currentId)) {
      currentId = sessions[0].id;
    }
    sessionSelect.value = currentId;
    if (forceReconnect || currentId !== previousId || !source) {
      connect(currentId);
    }
  }

  sessionSelect.addEventListener('change', () => {
    currentId = sessionSelect.value;
    retryDelay = 1000;
    setError('');
    setFeedback('');
    connect(currentId);
  });

  $('refresh').addEventListener('click', () => {
    setError('');
    refresh(false);
  });

  followBtn.addEventListener('click', () => {
    followOutput = !followOutput;
    updateFollowButton();
    if (followOutput) {
      terminal.scrollTop = terminal.scrollHeight;
      flushPending();
    }
  });

  wrapBtn.addEventListener('click', () => {
    wrapOn = !wrapOn;
    applyWrap();
  });

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) refresh(false);
  });

  $('copy').addEventListener('click', async () => {
    const sel = window.getSelection ? window.getSelection() : null;
    const selected = sel && !sel.isCollapsed &&
      (terminal.contains(sel.anchorNode) || terminal.contains(sel.focusNode)) ? sel.toString() : '';
    const text = selected || snapshotText;
    if (!text) {
      setError('Nothing to copy');
      return;
    }
    const doneMsg = selected ? 'Selected text copied.' : 'Snapshot copied.';
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        fallbackCopy(text);
      }
      setError('');
      setFeedback(doneMsg, 'ok');
    } catch (_) {
      try {
        fallbackCopy(text);
        setError('');
        setFeedback(doneMsg, 'ok');
      } catch (__) {
        setError('Copy failed');
      }
    }
  });

  function fallbackCopy(text) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    ta.setSelectionRange(0, text.length);
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    if (!ok) throw new Error('copy failed');
  }

  async function postInput(path, payload, successMsg) {
    const requestId = newRequestId();
    let res;
    try {
      res = await fetch(path, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-RC-CSRF': '1',
          'X-RC-Request-Id': requestId
        },
        body: JSON.stringify(payload)
      });
    } catch (_) {
      setError('Delivery uncertain — connection lost. Check the terminal before retrying; input was not auto-retried.');
      setFeedback('', '');
      return { ok: false, uncertain: true };
    }
    let data = null;
    try { data = await res.json(); } catch (_) { /* ignore */ }
    if (res.status === 401) {
      teardown();
      window.location.replace('/pair');
      return { ok: false, uncertain: false };
    }
    if (!res.ok) {
      const msg = data && typeof data.error === 'string' ? data.error : ('HTTP ' + res.status);
      setError(msg);
      setFeedback('Rejected.', 'err');
      return { ok: false, uncertain: false };
    }
    setError('');
    setFeedback(data && data.duplicate ? successMsg + ' (duplicate ignored).' : successMsg, 'ok');
    return { ok: true, uncertain: false };
  }

  async function paste() {
    if (busy) return;
    if (!currentId) {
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
      const result = await postInput('/api/sessions/' + encodeURIComponent(currentId) + '/paste', { text },
        'Pasted without submitting.');
      if (result.ok && prompt.value === text) prompt.value = '';
    } finally {
      setBusy(false);
    }
  }

  async function sendKey(key) {
    if (busy || !currentId) return;
    setBusy(true);
    setError('');
    setFeedback('Sending ' + key + '…', '');
    try {
      await postInput('/api/sessions/' + encodeURIComponent(currentId) + '/keys', { key }, 'Sent ' + key + '.');
    } finally {
      setBusy(false);
    }
  }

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
  refresh(false);
})();
