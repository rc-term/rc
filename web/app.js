(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const terminal = $('terminal');
  const prompt = $('prompt');
  const sessionSelect = $('session');
  const statusText = $('statusText');
  const dot = $('dot');
  const errorEl = $('error');
  const terminalMeta = $('terminalMeta');
  const pasteMode = $('pasteMode');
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

  function setStatus(text, kind) {
    statusText.textContent = text;
    dot.className = 'dot' + (kind ? ' ' + kind : '');
  }

  function setError(msg) {
    errorEl.textContent = msg || '';
  }

  function setBusy(value) {
    busy = value;
    for (const b of actionButtons) b.disabled = value;
  }

  async function api(path, options) {
    const res = await fetch(path, options);
    let data = null;
    if (res.status !== 204) {
      try { data = await res.json(); } catch (_) { /* ignore */ }
    }
    if (!res.ok) {
      const msg = data && typeof data.error === 'string' ? data.error : 'HTTP ' + res.status;
      throw new Error(msg);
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

  function applySnapshot(snap) {
    const text = typeof snap.text === 'string' ? snap.text : '';
    const atBottom = terminal.scrollHeight - terminal.scrollTop - terminal.clientHeight < 48;
    const oldTop = terminal.scrollTop;
    snapshotText = text;
    terminal.textContent = text;
    if (firstSnapshot || atBottom) {
      terminal.scrollTop = terminal.scrollHeight;
    } else {
      terminal.scrollTop = oldTop;
    }
    firstSnapshot = false;
    bracketedPaste = Boolean(snap.bracketedPaste);
    const dims = (snap.width || 0) + '×' + (snap.height || 0);
    terminalMeta.textContent = (snap.sessionName || '') + ' · ' + dims +
      (snap.truncated ? ' · truncated' : '');
    pasteMode.textContent = bracketedPaste ? 'Paste: bracketed' : 'Paste: raw (single-line)';
  }

  function connect(id) {
    teardown();
    firstSnapshot = true;
    bracketedPaste = false;
    snapshotText = '';
    terminal.textContent = '';
    terminalMeta.textContent = 'Connecting…';
    pasteMode.textContent = '';
    setError('');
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
      setStatus('unavailable', 'err');
      setError('Session unavailable');
      scheduleRetry();
    });
    es.onerror = () => {
      if (source !== es) return;
      teardown();
      setStatus('reconnecting…', 'warn');
      scheduleRetry();
    };
  }

  async function refresh(forceReconnect) {
    let data;
    try {
      data = await api('/api/sessions');
    } catch (err) {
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
    connect(currentId);
  });

  $('refresh').addEventListener('click', () => {
    setError('');
    refresh(false);
  });

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) refresh(false);
  });

  $('copy').addEventListener('click', async () => {
    if (!snapshotText) {
      setError('Nothing to copy');
      return;
    }
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(snapshotText);
      } else {
        fallbackCopy(snapshotText);
      }
      setError('');
    } catch (_) {
      try {
        fallbackCopy(snapshotText);
        setError('');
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
    try {
      await api('/api/sessions/' + encodeURIComponent(currentId) + '/paste', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-RC-CSRF': '1' },
        body: JSON.stringify({ text })
      });
      if (prompt.value === text) prompt.value = '';
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function sendKey(key) {
    if (busy || !currentId) return;
    setBusy(true);
    setError('');
    try {
      await api('/api/sessions/' + encodeURIComponent(currentId) + '/keys', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-RC-CSRF': '1' },
        body: JSON.stringify({ key })
      });
    } catch (err) {
      setError(err.message);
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

  refresh(false);
})();
