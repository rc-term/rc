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
  let wrapOn = initialWrap();
  let fontSize = null;
  let view = 'dashboard';
  let viewGen = 0;
  let restoreScrollTop = null;
  let dashTimer = null;
  let recentRequestIds = [];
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
    if (snapshotText) {
      const top = terminal.scrollTop;
      const shown = displayText(snapshotText);
      terminal.textContent = shown;
      setScrollTop(followOutput ? lastContentScrollTop(shown) : top);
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

  function lastContentScrollTop(text) {
    // Use the real laid-out height (wrapped lines count multiple visual
    // rows), minus trailing blank rows from the capture padding.
    const lines = text.split('\n');
    let trailing = 0;
    for (let i = lines.length - 1; i >= 0 && lines[i].trim() === ''; i--) trailing++;
    if (trailing >= lines.length) return 0;
    const lh = parseFloat(getComputedStyle(terminal).lineHeight) || 17;
    return Math.max(0, terminal.scrollHeight - terminal.clientHeight - trailing * lh);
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

  function displayText(text) {
    if (!wrapOn) return text.replace(/\t/g, '  ');
    // Display-only presentation: collapse runs of blank lines and clamp
    // long decorative separators. The raw snapshot is preserved verbatim
    // for copying and for the exact (no-wrap) view.
    const out = [];
    let blanks = 0;
    for (const line of text.split('\n')) {
      if (/^\s*$/.test(line)) {
        blanks += 1;
        if (blanks <= 1) out.push('');
        continue;
      }
      blanks = 0;
      if (line.length > 44 && /^\s*[-=_~*#+]{10,}\s*$/.test(line)) {
        out.push(line.slice(0, 44).trimEnd() + ' …');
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
    const shown = displayText(text);
    terminal.textContent = shown;
    if (firstSnapshot) {
      if (reconnectScrollTop != null && !followOutput) {
        setScrollTop(reconnectScrollTop);
      } else {
        // Land on the last content line so trailing blank pane lines do
        // not push the latest output out of view.
        setScrollTop(lastContentScrollTop(shown));
      }
      reconnectScrollTop = null;
      restoreScrollTop = null;
    } else if (followOutput) {
      setScrollTop(lastContentScrollTop(shown));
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
      setScrollTop(lastContentScrollTop(displayText(snapshotText)));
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
    terminal.textContent = '';
    terminalMeta.textContent = 'Connecting…';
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
      renderDashboard();
      setStatus(sessions.length ? 'connected' : 'no shared sessions', sessions.length ? 'ok' : 'err');
      return;
    }
    if (!sessions.some((s) => s.id === currentId)) {
      setStatus('unavailable', 'err');
      closeSession('Session is no longer shared.');
      return;
    }
    if (forceReconnect || !source) {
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
    setScrollTop(lastContentScrollTop(displayText(snapshotText)));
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
      setScrollTop(lastContentScrollTop(displayText(snapshotText)));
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

  function autoGrow() {
    prompt.style.height = 'auto';
    prompt.style.height = prompt.scrollHeight + 'px';
  }
  prompt.addEventListener('input', autoGrow);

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
