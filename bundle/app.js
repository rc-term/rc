(function () {
  var SKELETON = "  <header>\n    <button id=\"backBtn\" type=\"button\" class=\"icon-btn hidden\" aria-label=\"Back to sessions\" title=\"Back to sessions\">&#8249;</button>\n    <span id=\"headerTitle\" class=\"brand\">rc</span>\n    <span id=\"status\" class=\"status\" role=\"status\">\n      <span id=\"dot\" class=\"dot\"></span>\n      <span id=\"statusText\">connecting\u2026</span>\n    </span>\n    <span class=\"spacer\"></span>\n    <button id=\"menuBtn\" type=\"button\" class=\"icon-btn hidden\" aria-label=\"More options\" aria-haspopup=\"menu\" aria-expanded=\"false\" title=\"More options\">&#8943;</button>\n    <div id=\"overflowMenu\" class=\"menu hidden\" role=\"menu\">\n      <button id=\"follow\" type=\"button\" class=\"menu-item toggle\" aria-pressed=\"true\">Follow: on</button>\n      <button id=\"wrap\" type=\"button\" class=\"menu-item toggle\" aria-pressed=\"true\">Wrap: on</button>\n      <button id=\"fontDown\" type=\"button\" class=\"menu-item\">A\u2212 Smaller text</button>\n      <button id=\"fontUp\" type=\"button\" class=\"menu-item\">A+ Larger text</button>\n      <button id=\"selectCopy\" type=\"button\" class=\"menu-item\">Copy to end</button>\n      <button id=\"copyLast\" type=\"button\" class=\"menu-item\">Copy last 200 lines</button>\n      <button id=\"copyBuffer\" type=\"button\" class=\"menu-item\">Copy entire buffer</button>\n      <button id=\"menuRefresh\" type=\"button\" class=\"menu-item\">Refresh</button>\n      <button id=\"readingToggle\" type=\"button\" class=\"menu-item\" aria-pressed=\"false\">Hide composer</button>\n      <div id=\"menuInfo\" class=\"menu-info\">No session</div>\n    </div>\n  </header>\n  <main>\n    <section id=\"dashboardView\" class=\"dashboard\">\n      <h1 class=\"dash-title\">Sessions</h1>\n      <p id=\"serverVersion\" class=\"server-version\"></p>\n      <button id=\"newSessionBtn\" type=\"button\" class=\"new-session-btn primary\">+ New session</button>\n      <form id=\"newSessionForm\" class=\"new-session-form hidden\">\n        <label>Name (optional)\n          <input id=\"newName\" type=\"text\" placeholder=\"auto\" autocomplete=\"off\" autocapitalize=\"off\" autocorrect=\"off\" spellcheck=\"false\">\n        </label>\n        <label>Folder on the Mac\n          <input id=\"newCwd\" type=\"text\" placeholder=\"~/projects/my-app (blank = home)\" autocomplete=\"off\" autocapitalize=\"off\" autocorrect=\"off\" spellcheck=\"false\">\n        </label>\n        <label>Command\n          <input id=\"newCommand\" type=\"text\" placeholder=\"muse (blank = shell)\" autocomplete=\"off\" autocapitalize=\"off\" autocorrect=\"off\" spellcheck=\"false\">\n        </label>\n        <div id=\"newError\" class=\"error\" role=\"alert\"></div>\n        <div class=\"new-actions\">\n          <button id=\"newCancel\" type=\"button\">Cancel</button>\n          <button id=\"newCreate\" type=\"submit\" class=\"primary\">Create</button>\n        </div>\n      </form>\n      <div id=\"sessionList\" class=\"session-list\"></div>\n      <p id=\"dashEmpty\" class=\"dash-empty hidden\">No shared sessions.<br>Share one on the Mac with <code>rc share &lt;session&gt;</code>, then refresh.</p>\n      <div id=\"dashError\" class=\"error\" role=\"alert\"></div>\n    </section>\n    <section id=\"sessionView\" class=\"session-view hidden\">\n      <section class=\"terminal-wrap\">\n        <span id=\"staleBadge\" class=\"badge stale-chip hidden\">stale</span>\n        <pre id=\"terminal\" class=\"terminal\" tabindex=\"0\" aria-label=\"Terminal output\"></pre>\n        <button id=\"jumpBtn\" type=\"button\" class=\"jump-btn hidden\">\u2193 Latest</button>\n      </section>\n      <div id=\"selectBar\" class=\"select-bar hidden\">\n        <span id=\"selectInfo\" class=\"select-info\">Select mode</span>\n        <button id=\"selectCopyRange\" type=\"button\">Copy to end</button>\n        <button id=\"selectCopyAll\" type=\"button\">Copy all</button>\n        <button id=\"selectExit\" type=\"button\">Exit</button>\n      </div>\n      <section class=\"composer\" id=\"composer\">\n        <div class=\"composer-row\">\n          <textarea id=\"prompt\" rows=\"1\" placeholder=\"Message\u2026\" autocomplete=\"off\" autocapitalize=\"off\" autocorrect=\"off\" spellcheck=\"false\"></textarea>\n          <button id=\"send\" type=\"button\" class=\"primary send-btn\">Send</button>\n          <button id=\"keysToggle\" type=\"button\" class=\"small-btn toggle\" aria-expanded=\"false\" title=\"More keys\">Keys</button>\n        </div>\n        <div id=\"advKeys\" class=\"buttons adv-row hidden\">\n          <button id=\"paste\" type=\"button\">Paste</button>\n          <button id=\"enter\" type=\"button\" class=\"submit\">Enter</button>\n          <button id=\"escape\" type=\"button\">Esc</button>\n          <button id=\"ctrlc\" type=\"button\">Ctrl+C</button>\n          <button id=\"up\" type=\"button\" aria-label=\"Up\">\u2191</button>\n          <button id=\"down\" type=\"button\" aria-label=\"Down\">\u2193</button>\n          <button id=\"left\" type=\"button\" aria-label=\"Left\">\u2190</button>\n          <button id=\"right\" type=\"button\" aria-label=\"Right\">\u2192</button>\n          <button id=\"tab\" type=\"button\">Tab</button>\n        </div>\n        <div id=\"feedback\" class=\"feedback\" role=\"status\" aria-live=\"polite\"></div>\n        <div id=\"error\" class=\"error\" role=\"alert\"></div>\n      </section>\n    </section>\n  </main>\n  ";
  var CSS = ":root {\n  color-scheme: dark light;\n  --bg: #0b0f14;\n  --panel: #111821;\n  --panel-2: #161f2b;\n  --border: #263243;\n  --text: #e6edf3;\n  --muted: #8b98a9;\n  --accent: #4c9aff;\n  --ok: #3fb950;\n  --warn: #d29922;\n  --err: #f85149;\n  --term-bg: #05080c;\n  --term-text: #d7e2ee;\n  --primary-bg: #1b3a63;\n  --primary-border: #2f5f9e;\n  --submit-bg: #1d4b2a;\n  --submit-border: #2f7a44;\n  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, \"Liberation Mono\", monospace;\n}\n@media (prefers-color-scheme: light) {\n  :root {\n    --bg: #f4f7fb;\n    --panel: #ffffff;\n    --panel-2: #eef3f9;\n    --border: #cfdae8;\n    --text: #14202e;\n    --muted: #5b6b7d;\n    --accent: #1558c0;\n    --ok: #1f883d;\n    --warn: #9a6700;\n    --err: #cf222e;\n    --term-bg: #ffffff;\n    --term-text: #17212b;\n    --primary-bg: #dbeafe;\n    --primary-border: #7aa7e8;\n    --submit-bg: #d7f5df;\n    --submit-border: #62b97a;\n  }\n}\n* { box-sizing: border-box; }\nhtml, body { height: 100%; overflow: hidden; }\n:root {\n  --safe-top: env(safe-area-inset-top);\n  --topbar-h: 42px;\n  --composer-h: 96px;\n}\nbody {\n  margin: 0;\n  background: var(--bg);\n  color: var(--text);\n  font: 15px/1.4 -apple-system, BlinkMacSystemFont, \"Segoe UI\", sans-serif;\n  display: flex;\n  flex-direction: column;\n  height: 100dvh;\n  /* Anchor the layout to the viewport: iOS rubber-band page scrolling must\n     never be able to move the fixed bars off-screen. */\n  position: fixed;\n  top: 0;\n  left: 0;\n  right: 0;\n  padding: 0 env(safe-area-inset-right) 0 env(safe-area-inset-left);\n}\n@media (display-mode: standalone) {\n  :root { --safe-top: max(env(safe-area-inset-top), 24px); }\n}\n.sr-only {\n  position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;\n  overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0;\n}\n.hidden { display: none !important; }\nheader {\n  display: flex;\n  align-items: center;\n  gap: 8px;\n  padding: 8px 10px;\n  background: var(--panel);\n  border-bottom: 1px solid var(--border);\n  flex-wrap: wrap;\n}\n.brand { font-weight: 700; font-size: 18px; letter-spacing: 0.04em; color: var(--accent); }\nselect, button, textarea, input {\n  font: inherit;\n  color: var(--text);\n  background: var(--panel-2);\n  border: 1px solid var(--border);\n  border-radius: 8px;\n}\nselect {\n  flex: 1;\n  min-width: 0;\n  min-height: 40px;\n  padding: 6px 8px;\n  font-size: 16px;\n}\nbutton {\n  min-height: 38px;\n  padding: 6px 10px;\n  cursor: pointer;\n  touch-action: manipulation;\n  white-space: nowrap;\n}\nbutton:active { transform: translateY(1px); }\nbutton:disabled { opacity: 0.45; cursor: default; }\nbutton:focus-visible, select:focus-visible, textarea:focus-visible, input:focus-visible, .terminal:focus-visible {\n  outline: 2px solid var(--accent);\n  outline-offset: 1px;\n}\n.icon-btn { min-width: 44px; padding: 8px; font-size: 18px; }\n.small-btn { min-height: 36px; padding: 4px 10px; font-size: 13px; }\n.toggle[aria-pressed=\"false\"] { color: var(--muted); background: transparent; }\n.toggle[aria-pressed=\"true\"] { border-color: var(--accent); }\n.status { display: flex; align-items: center; gap: 6px; font-size: 13px; color: var(--muted); min-width: 0; }\n.dot { width: 9px; height: 9px; border-radius: 50%; background: var(--muted); flex: 0 0 auto; }\n.dot.ok { background: var(--ok); }\n.dot.warn { background: var(--warn); }\n.dot.err { background: var(--err); }\nmain { flex: 1; min-height: 0; display: flex; flex-direction: column; gap: 8px; padding: 8px; }\n.terminal-wrap {\n  flex: 1;\n  min-height: 0;\n  display: flex;\n  flex-direction: column;\n  background: var(--term-bg);\n  border: 1px solid var(--border);\n  border-radius: 10px;\n  overflow: hidden;\n}\n.terminal-bar {\n  display: flex;\n  align-items: center;\n  gap: 8px;\n  padding: 4px 8px;\n  background: var(--panel);\n  border-bottom: 1px solid var(--border);\n  font-size: 12px;\n  color: var(--muted);\n  flex-wrap: wrap;\n}\n.spacer { flex: 1 1 auto; }\n.meta { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }\n.badge {\n  display: inline-block;\n  padding: 1px 6px;\n  border-radius: 999px;\n  border: 1px solid var(--warn);\n  color: var(--warn);\n  font-size: 11px;\n  text-transform: uppercase;\n  letter-spacing: 0.04em;\n}\n.terminal {\n  flex: 1;\n  min-height: 120px;\n  margin: 0;\n  padding: 8px;\n  overflow: auto;\n  font: 13px/1.35 var(--mono);\n  color: var(--term-text);\n  background: var(--term-bg);\n  white-space: pre;\n  tab-size: 4;\n  user-select: text;\n  -webkit-user-select: text;\n  -webkit-overflow-scrolling: touch;\n  transition: opacity 0.15s ease;\n}\n.terminal.stale { opacity: 0.5; }\n.composer {\n  background: var(--panel);\n  border: 1px solid var(--border);\n  border-radius: 10px;\n  padding: 8px;\n  display: flex;\n  flex-direction: column;\n  gap: 6px;\n}\n.composer-head { display: flex; justify-content: space-between; gap: 8px; font-size: 12px; color: var(--muted); }\ntextarea {\n  width: 100%;\n  resize: vertical;\n  min-height: 72px;\n  max-height: 42dvh;\n  padding: 8px;\n  font-size: 16px;\n  line-height: 1.35;\n}\n.buttons { display: flex; flex-wrap: wrap; gap: 6px; }\n.buttons button { flex: 1 1 auto; min-width: 52px; padding: 8px 10px; }\n.primary { background: var(--primary-bg); border-color: var(--primary-border); }\n.submit { background: var(--submit-bg); border-color: var(--submit-border); }\n.select-bar { display: flex; gap: 6px; align-items: center; padding: 6px 8px; background: var(--panel); border-top: 1px solid var(--border); }\n.select-info { flex: 1; min-width: 0; font-size: 13px; color: var(--muted); }\n.select-bar button { padding: 5px 9px; min-height: 34px; font-size: 13px; background: var(--panel-2); border: 1px solid var(--border); border-radius: 6px; color: var(--text); }\n.terminal.select-lines .select-line { white-space: pre-wrap; overflow-wrap: anywhere; cursor: pointer; }\n.select-line.range-start, .select-line.range-end { background: var(--primary-bg); }\n.select-line.in-range { background: var(--panel-2); }\n.feedback { min-height: 1.2em; color: var(--muted); font-size: 13px; word-break: break-word; }\n.feedback.ok { color: var(--ok); }\n.feedback.warn { color: var(--warn); }\n.feedback.err { color: var(--err); }\n.error { min-height: 1.2em; color: var(--err); font-size: 13px; word-break: break-word; }\n.pair-page { align-items: center; justify-content: center; padding: 16px; padding-top: calc(16px + var(--safe-top)); }\n.pair-card {\n  width: 100%;\n  max-width: 420px;\n  background: var(--panel);\n  border: 1px solid var(--border);\n  border-radius: 14px;\n  padding: 18px;\n  display: flex;\n  flex-direction: column;\n  gap: 12px;\n  margin: auto;\n}\n.pair-card h1 { margin: 0; font-size: 21px; }\n.pair-help { margin: 0; color: var(--muted); font-size: 14px; }\n.pair-help code { font-family: var(--mono); color: var(--text); }\n.pair-card form { display: flex; flex-direction: column; gap: 8px; }\n.pair-card label { font-size: 13px; color: var(--muted); }\n.pair-card input { min-height: 44px; padding: 8px 10px; font-size: 16px; }\n@media (max-width: 699px), (orientation: landscape) and (max-height: 520px) {\n  .terminal { white-space: pre-wrap; overflow-wrap: anywhere; }\n}\n.terminal.nowrap { white-space: pre; overflow-wrap: normal; }\n@media (min-width: 700px) {\n  main { max-width: 980px; width: 100%; margin: 0 auto; }\n  .terminal { font-size: 14px; }\n}\n@media (orientation: landscape) and (max-height: 520px) {\n  header { padding: 4px 8px; }\n  main { gap: 4px; padding: 4px; }\n  .terminal { min-height: 80px; }\n  textarea { min-height: 48px; max-height: 28dvh; }\n  button { min-height: 34px; }\n}\n.dashboard { flex: 1; min-height: 0; overflow: auto; width: 100%; }\n.dash-title { font-size: 17px; margin: 2px 2px 10px; }\n.server-version { margin: 0 2px 10px; font-size: 12px; color: var(--muted); font-family: var(--mono); }\n.server-version:empty { display: none; }\n.new-session-btn { width: 100%; min-height: 44px; margin-bottom: 10px; font-weight: 700; }\n.new-session-form { display: flex; flex-direction: column; gap: 8px; margin-bottom: 12px; padding: 12px; background: var(--panel); border: 1px solid var(--border); border-radius: 10px; }\n.new-session-form label { display: flex; flex-direction: column; gap: 4px; font-size: 13px; color: var(--muted); }\n.new-session-form input { min-height: 44px; padding: 8px 10px; font-size: 16px; }\n.new-actions { display: flex; gap: 8px; }\n.new-actions button { flex: 1 1 0; min-height: 44px; }\n.session-list { display: flex; flex-direction: column; gap: 8px; }\n.session-row { display: flex; align-items: center; gap: 10px; width: 100%; min-height: 56px; padding: 10px 12px; background: var(--panel); border: 1px solid var(--border); border-radius: 10px; color: var(--text); cursor: pointer; text-align: left; }\n.smeta-lines { display: flex; flex-direction: column; min-width: 0; flex: 1 1 auto; }\n.session-row .sname { font-weight: 600; font-size: 15px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }\n.session-row .scmd { color: var(--muted); font-size: 12px; font-family: var(--mono); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }\n.session-row .smeta { font-size: 11px; color: var(--muted); white-space: nowrap; flex: none; }\n.act-dot { width: 9px; height: 9px; border-radius: 50%; background: var(--border); flex: none; }\n.act-dot.recent { background: var(--ok); }\n@media (prefers-reduced-motion: no-preference) {\n  .act-dot.recent { animation: actpulse 1.6s ease-in-out infinite; }\n  @keyframes actpulse { 50% { opacity: 0.35; } }\n}\n.dash-empty { color: var(--muted); font-size: 14px; line-height: 1.5; padding: 8px 2px; }\n.session-view { flex: 1; min-height: 0; display: flex; flex-direction: column; gap: 8px; }\n.send-btn { flex: 2 1 110px; font-weight: 700; }\n.adv-row { align-items: center; }\n.adv-keys { display: flex; flex-wrap: wrap; gap: 6px; flex: 1 1 auto; min-width: 0; }\ntextarea { min-height: 56px; max-height: 38dvh; }\n@media (max-width: 699px) {\n  header { padding: 6px 8px; gap: 6px; }\n  .brand { font-size: 16px; }\n  main { padding: 6px; gap: 6px; }\n  .terminal-bar { padding: 4px 6px; gap: 6px; }\n  .terminal { font-size: 12px; padding: 6px; }\n  .session-view { gap: 6px; }\n}\n@media (orientation: landscape) and (max-height: 520px) {\n  .session-row { min-height: 48px; padding: 8px 10px; }\n}\nheader { position: fixed; top: 0; left: 0; right: 0; z-index: 40; padding-top: var(--safe-top); padding-right: max(6px, env(safe-area-inset-right)); padding-bottom: 2px; padding-left: max(6px, env(safe-area-inset-left)); gap: 6px; }\n.brand { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 16px; }\n.status { font-size: 11px; min-width: 0; }\n.status span:last-child { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }\n.icon-btn { min-width: 36px; min-height: 36px; padding: 5px; }\nmain { padding: 4px; gap: 4px; padding-top: calc(var(--topbar-h) + var(--safe-top)); padding-bottom: var(--composer-h); }\n.menu { position: absolute; top: calc(100% + 2px); right: 6px; z-index: 30; display: flex; flex-direction: column; gap: 2px; min-width: 214px; max-width: calc(100vw - 16px); padding: 6px; background: var(--panel); border: 1px solid var(--border); border-radius: 10px; }\n.menu-item { text-align: left; min-height: 36px; padding: 6px 10px; border: 1px solid transparent; background: transparent; border-radius: 8px; font-size: 14px; }\n.menu-item:active { background: var(--border); }\n.menu-info { font-size: 11px; color: var(--muted); font-family: var(--mono); padding: 6px 10px 2px; border-top: 1px solid var(--border); margin-top: 4px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 280px; }\n.terminal-wrap { position: relative; }\n.stale-chip { position: absolute; top: 6px; right: 6px; z-index: 6; margin: 0; }\n.jump-btn { position: absolute; right: 8px; bottom: 8px; z-index: 6; min-height: 32px; padding: 5px 11px; border-radius: 999px; background: var(--panel); border: 1px solid var(--border); color: var(--text); font-size: 12px; font-weight: 600; }\n.session-view { gap: 4px; }\n.composer { position: fixed; left: 0; right: 0; bottom: 0; z-index: 40; border-radius: 10px 10px 0 0; border-bottom: none; padding: 6px; padding-left: max(6px, env(safe-area-inset-left)); padding-right: max(6px, env(safe-area-inset-right)); padding-bottom: max(6px, env(safe-area-inset-bottom)); gap: 6px; }\n.composer-row { display: flex; gap: 6px; align-items: flex-end; }\n.composer-row textarea { flex: 1 1 auto; min-width: 0; }\n.composer-row button { flex: 0 0 auto; }\n.send-btn { flex: 0 0 auto; min-width: 62px; font-weight: 700; }\ntextarea { min-height: 38px; max-height: 30dvh; font-size: 16px; }\n.feedback:empty, .error:empty { display: none; }\n@media (max-width: 699px) {\n  .terminal { padding: 4px; }\n  .composer { padding: 4px; padding-left: max(4px, env(safe-area-inset-left)); padding-right: max(4px, env(safe-area-inset-right)); padding-bottom: max(4px, env(safe-area-inset-bottom)); }\n}\n";
  var out = document.getElementById('boot-out');
  if (out) out.remove();
  var st = document.createElement('style');
  st.textContent = CSS;
  document.head.appendChild(st);
  var t = document.createElement('template');
  t.innerHTML = SKELETON;
  document.body.appendChild(t.content);
})();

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

  // --- E2EE transport -------------------------------------------------------
  // Noise_NN_25519_AESGCM_SHA256 with transcript-bound signatures, matching
  // e2ee.go byte for byte. Plaintext exists only in this trusted context and
  // on the Mac; the relay carries handshake bytes and AES-GCM ciphertext
  // frames only. The Mac identity is pinned by the verifier (QR enrollment);
  // the device identity is the enrolled P-256 key in IndexedDB.
  const __RC_CFG__ = window.__RC_CONFIG__ || {};
  delete window.__RC_CONFIG__;
  // Deferred trust-transition pin commit (boot.js, delta5 D5-02):
  // present only when this load transitions trust (first pin /
  // relay change / Mac replacement). Invoked ONLY after the
  // enrollment is redeemed and the device record durably saved;
  // a failed enrollment never commits the new pin.
  const __RC_COMMIT_PIN__ = window.__RC_COMMIT_PIN__ || null;
  delete window.__RC_COMMIT_PIN__;
  const __E2EE_ENC__ = new TextEncoder();
  const __E2EE_DEC__ = new TextDecoder();
  function b64uDecode(s) {
    let b = String(s).replace(/-/g, '+').replace(/_/g, '/');
    while (b.length % 4) b += '=';
    const bin = atob(b);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function e2eeCat(...parts) {
    let n = 0;
    for (const p of parts) n += p.length;
    const o = new Uint8Array(n);
    let off = 0;
    for (const p of parts) { o.set(p, off); off += p.length; }
    return o;
  }
  function e2eeU32(n) { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n >>> 0); return b; }
  function e2eeU16(n) { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, n & 0xffff); return b; }
  function e2eeNonce(n) {
    const iv = new Uint8Array(12);
    const dv = new DataView(iv.buffer);
    dv.setUint32(4, Math.floor(n / 4294967296));
    dv.setUint32(8, n >>> 0);
    return iv;
  }
  async function e2eeSha256(...parts) {
    return new Uint8Array(await crypto.subtle.digest('SHA-256', e2eeCat(...parts)));
  }
  async function e2eeHmac(key, data) {
    const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return new Uint8Array(await crypto.subtle.sign('HMAC', k, data));
  }
  async function e2eeHkdf(salt, ikm, count) {
    const prk = await e2eeHmac(salt, ikm);
    const outs = [];
    let t = new Uint8Array(0);
    for (let i = 1; i <= count; i++) {
      t = await e2eeHmac(prk, e2eeCat(t, new Uint8Array([i])));
      outs.push(t);
    }
    return outs;
  }
  async function e2eeSeal(key, ad, pt, nonce) {
    const k = await crypto.subtle.importKey('raw', key, { name: 'AES-GCM' }, false, ['encrypt']);
    // Noise EncryptWithAd: AD is authenticated, not appended to the
    // plaintext (WebCrypto additionalData, tag appended on output).
    return new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: e2eeNonce(nonce), additionalData: ad }, k, pt));
  }
  async function e2eeOpen(key, ad, ct, nonce) {
    const k = await crypto.subtle.importKey('raw', key, { name: 'AES-GCM' }, false, ['decrypt']);
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: e2eeNonce(nonce), additionalData: ad }, k, ct));
  }
  // Transport-frame variants taking a pre-imported CryptoKey (the
  // split keys are imported once; per-frame importKey awaits were
  // the reordering hazard serialized by the send/recv chains).
  const e2eeEmptyAD = new Uint8Array(0);
  async function e2eeSealKey(keyObj, pt, nonce) {
    return new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: e2eeNonce(nonce), additionalData: e2eeEmptyAD }, keyObj, pt));
  }
  async function e2eeOpenKey(keyObj, ct, nonce) {
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: e2eeNonce(nonce), additionalData: e2eeEmptyAD }, keyObj, ct));
  }
  async function e2eeDH(priv, pubRaw) {
    const pub = await crypto.subtle.importKey('raw', pubRaw, { name: 'X25519' }, false, []);
    return new Uint8Array(await crypto.subtle.deriveBits({ name: 'X25519', public: pub }, priv, 256));
  }
  class E2EESym {
    constructor(protoName) {
      const h = new Uint8Array(32);
      h.set(__E2EE_ENC__.encode(protoName));
      this.h = h; this.ck = h.slice(); this.k = null; this.n = 0;
    }
    async mixHash(data) { this.h = await e2eeSha256(this.h, data); }
    async mixKey(ikm) { const o = await e2eeHkdf(this.ck, ikm, 2); this.ck = o[0]; this.k = o[1]; this.n = 0; }
    async encHash(pt) { const ct = await e2eeSeal(this.k, this.h, pt, this.n); this.n++; await this.mixHash(ct); return ct; }
    async decHash(ct) { const pt = await e2eeOpen(this.k, this.h, ct, this.n); this.n++; await this.mixHash(ct); return pt; }
    async split() { return e2eeHkdf(this.ck, new Uint8Array(0), 2); }
  }
  // stageDeviceRecord persists a pre-enrollment (deviceID='')
  // keypair WITHOUT clobbering a different tab's staged keypair
  // (closure M09): inside one readwrite transaction it re-reads
  // the stored record; adoption is scoped to THIS enrollment
  // (closure M09 delta3/delta4): staged and enrolled records
  // alike adopt only on enrollCapHash match; anything else is
  // replaced by the caller's fresh keypair.
  // Resolves on transaction complete.
  async function stageDeviceRecord(record) {
    const db = await new Promise((resolve, reject) => {
      const req = indexedDB.open('rc-device-key', 1);
      req.onupgradeneeded = () => { req.result.createObjectStore('keys'); };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    return await new Promise((resolve, reject) => {
      const tx = db.transaction('keys', 'readwrite');
      const store = tx.objectStore('keys');
      let adopted = null;
      const getReq = store.get('device');
      getReq.onsuccess = () => {
        const cur = getReq.result;
        // Adopt an existing record only when it belongs to THIS
        // enrollment (closure M09 delta3/delta4): BOTH staged
        // and enrolled records require an enrollCapHash match.
        // A staged record from a PRIOR QR must not be adopted:
        // it would reuse a possibly-revoked keypair and poison
        // enrollCapHash (ready save would persist the old hash
        // under the new device id, breaking later same-QR
        // recovery). Legacy hash-less records are replaced by
        // the caller's fresh keypair (one-time re-pair).
        if (cur && cur.privateKey && cur.publicKey &&
            record.enrollCapHash && cur.enrollCapHash === record.enrollCapHash) {
          adopted = cur;
        } else {
          store.put(record, 'device');
        }
      };
      getReq.onerror = () => reject(getReq.error);
      tx.oncomplete = () => resolve(adopted || record);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error);
    });
  }
  async function saveDeviceRecord(record) {
    const db = await new Promise((resolve, reject) => {
      const req = indexedDB.open('rc-device-key', 1);
      req.onupgradeneeded = () => { req.result.createObjectStore('keys'); };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    // Resolve on transaction COMPLETE, not request success:
    // onsuccess fires before commit, so a tab close/abort there
    // could lose a record the caller believes is durable.
    await new Promise((resolve, reject) => {
      const tx = db.transaction('keys', 'readwrite');
      const req = tx.objectStore('keys').put(record, 'device');
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error);
      req.onerror = () => reject(req.error);
    });
  }
  // --- Device-record backup (delta5 D5-02) ---------------------------------
  // Enrollment staging overwrites the 'device' record BEFORE the
  // capability is redeemed. To keep a failed/cancelled enrollment
  // from stranding the browser (old enrolled identity destroyed,
  // new one unenrolled), the previously ENROLLED record is first
  // preserved under 'device-backup' and restored on any failure
  // before the deferred pin commits; cleared on success. A tab
  // closed mid-enrollment leaves both records behind: the next
  // non-enrollment load detects staged-without-identity + backup
  // and restores (see e2eeHandshake).
  async function openDeviceDB() {
    return await new Promise((resolve, reject) => {
      const req = indexedDB.open('rc-device-key', 1);
      req.onupgradeneeded = () => { req.result.createObjectStore('keys'); };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }
  async function loadKeyRecord(key) {
    const db = await openDeviceDB();
    return await new Promise((resolve, reject) => {
      const req = db.transaction('keys', 'readonly').objectStore('keys').get(key);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
    });
  }
  async function saveKeyRecord(key, record) {
    const db = await openDeviceDB();
    await new Promise((resolve, reject) => {
      const tx = db.transaction('keys', 'readwrite');
      const req = tx.objectStore('keys').put(record, key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error);
      req.onerror = () => reject(req.error);
    });
  }
  async function deleteKeyRecord(key) {
    const db = await openDeviceDB();
    await new Promise((resolve, reject) => {
      const tx = db.transaction('keys', 'readwrite');
      const req = tx.objectStore('keys').delete(key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error);
      req.onerror = () => reject(req.error);
    });
  }
  async function restoreDeviceBackup() {
    try {
      const bk = await loadKeyRecord('device-backup');
      if (bk && bk.privateKey && bk.deviceID) {
        await saveKeyRecord('device', bk);
      }
      await deleteKeyRecord('device-backup');
    } catch (_) { /* best-effort: original failure wins */ }
  }

  function e2eeAuthError() { const e = new Error('Authentication required'); e.authRequired = true; return e; }
  function e2eeTransportError() { const e = new Error('Connection lost'); e.transport = true; return e; }
  let e2eeConn = null;
  let e2eeConnPromise = null;
  let e2eePendingWS = null;
  // e2eeGen increments on every clearAuthState: a handshake that
  // settles after a reset is stale and must neither be cached nor
  // close a newer handshake's socket.
  let e2eeGen = 0;
  async function e2eeHandshake() {
    const gen = e2eeGen;
    try {
      const conn = await e2eeHandshakeInner();
      if (e2eeGen === gen && e2eePendingWS === conn.ws) e2eePendingWS = null;
      return conn;
    } catch (e) {
      // A failed handshake must not leak its socket until the
      // server-side timeout reaps it. Only touch the pending
      // socket when no reset (and hence no newer handshake)
      // intervened.
      if (e2eeGen === gen && e2eePendingWS) { try { e2eePendingWS.close(); } catch (_) {} e2eePendingWS = null; }
      throw e;
    }
  }
  async function e2eeHandshakeInner() {
    const cfg = __RC_CFG__;
    const macPubRaw = b64uDecode(cfg.macEdPub || '');
    if (macPubRaw.length !== 32 || !cfg.relay || !(cfg.bundleVersion > 0)) throw e2eeAuthError();
    const relayWs = String(cfg.relay).replace(/^https:/, 'wss:').replace(/\/+$/, '') + '/ws';
    const ws = new WebSocket(relayWs);
    e2eePendingWS = ws;
    ws.binaryType = 'arraybuffer';
    const inbox = [];
    const waiters = [];
    let phase = 'hs';
    let deadErr = null;
    const failWaiters = (e) => { deadErr = e; while (waiters.length) waiters.shift().reject(e); };
    // Whole-handshake deadline: the open-socket timer bounds only
    // ws.onopen. A peer that stalls flight 2/3 forever must not
    // pin this handshake (or its buffered inbox) indefinitely.
    const hsTimer = setTimeout(() => { failWaiters(e2eeTransportError()); try { ws.close(); } catch (_) {} }, 30000);
    const nextMsg = () => new Promise((resolve, reject) => {
      if (deadErr) { reject(deadErr); return; }
      if (inbox.length) resolve(inbox.shift());
      else waiters.push({ resolve, reject });
    });
    const conn = {
      ws,
      sendCS: null,
      recvCS: null,
      sendQ: Promise.resolve(),
      recvQ: Promise.resolve(),
      streamHandler: null,
      pending: new Map(),
      seq: 0,
      async sendFrame(obj) {
        const data = __E2EE_ENC__.encode(JSON.stringify(obj));
        // Serialize sends: nonce allocation + encrypt + socket send
        // must be atomic w.r.t. other frames, or concurrent callers
        // reuse a nonce (catastrophic for AES-GCM) and frames reorder.
        const task = this.sendQ.then(async () => {
          if (this.ws.readyState !== 1) {
            // Dead socket: fail fast (and uncache) instead of
            // silently eating the frame and wedging callers
            // until their 30s request timeout.
            if (e2eeConn === conn) { e2eeConn = null; e2eeConnPromise = null; }
            throw e2eeTransportError();
          }
          const ct = await e2eeSealKey(this.sendCS.keyObj, data, this.sendCS.n);
          this.sendCS.n++;
          if (this.ws.readyState === 1) this.ws.send(ct);
        });
        this.sendQ = task.catch(() => {});
        return task;
      },
      sendForget(obj) { this.sendFrame(obj).catch(() => {}); },
      request(obj) {
        return new Promise((resolve, reject) => {
          const rid = 'r' + (++this.seq);
          obj.rid = rid;
          const to = setTimeout(() => { this.pending.delete(rid); reject(e2eeTransportError()); }, 30000);
          this.pending.set(rid, {
            resolve: (v) => { clearTimeout(to); resolve(v); },
            reject: (e) => { clearTimeout(to); reject(e); },
          });
          this.sendFrame(obj).catch(() => { this.pending.delete(rid); clearTimeout(to); reject(e2eeTransportError()); });
        });
      },
      setStreamHandler(fn) { this.streamHandler = fn; },
      deliver(frame) {
        if (frame && frame.rid && this.pending.has(frame.rid)) {
          const p = this.pending.get(frame.rid);
          this.pending.delete(frame.rid);
          p.resolve(frame);
          return;
        }
        if (this.streamHandler) this.streamHandler(frame);
      },
      failAll(e) {
        for (const p of this.pending.values()) p.reject(e);
        this.pending.clear();
      },
    };
    ws.onmessage = (ev) => {
      const buf = new Uint8Array(ev.data);
      if (phase !== 'live') {
        if (waiters.length) waiters.shift().resolve(buf);
        else if (inbox.length >= 8) {
          // Handshake phase legitimately buffers flight2+ready
          // only; an unbounded inbox is a memory-exhaustion path.
          failWaiters(e2eeTransportError());
          try { ws.close(); } catch (_) {}
        } else inbox.push(buf);
        return;
      }
      // Serialize receives: decrypt+deliver strictly in arrival
      // order with the next expected nonce. Concurrent async
      // handlers read the same nonce and desynchronize the stream.
      conn.recvQ = conn.recvQ.then(async () => {
        const pt = await e2eeOpenKey(conn.recvCS.keyObj, buf, conn.recvCS.n);
        conn.recvCS.n++;
        conn.deliver(JSON.parse(__E2EE_DEC__.decode(pt)));
      }).catch(() => {
        try { ws.close(); } catch (__) {}
      });
    };
    ws.onerror = () => { if (phase !== 'live') failWaiters(e2eeTransportError()); };
    ws.onclose = () => {
      if (phase !== 'live') { failWaiters(e2eeAuthError()); return; }
      // Only the current connection may clear the globals: a stale
      // socket's late onclose must not clobber a newer handshake.
      if (e2eeConn === conn) {
        e2eeConn = null;
        e2eeConnPromise = null;
      }
      conn.failAll(e2eeTransportError());
      if (conn.streamHandler) conn.streamHandler({ type: 'closed' });
    };
    await new Promise((resolve, reject) => {
      const to = setTimeout(() => reject(e2eeTransportError()), 20000);
      ws.onopen = () => { clearTimeout(to); resolve(); };
      const prevErr = ws.onerror;
      ws.onerror = (e) => { clearTimeout(to); reject(e2eeTransportError()); if (prevErr) prevErr(e); };
    });
    // Noise NN flights (matching e2ee.go pass2/pass3).
    const si = new E2EESym('Noise_NN_25519_AESGCM_SHA256');
    await si.mixHash(e2eeCat(__E2EE_ENC__.encode('rc-e2ee-v2\n'), macPubRaw));
    const kei = await crypto.subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']);
    const eiPub = new Uint8Array(await crypto.subtle.exportKey('raw', kei.publicKey));
    await si.mixHash(eiPub);
    await si.mixHash(new Uint8Array(0));
    ws.send(eiPub);
    const flight2 = await nextMsg().catch((e) => { throw (deadErr && deadErr.authRequired) ? e2eeAuthError() : e2eeTransportError(); });
    if (flight2.length < 32 + 16) throw e2eeAuthError();
    const erPub = flight2.slice(0, 32);
    await si.mixHash(erPub);
    const hPre2 = si.h.slice();
    await si.mixKey(await e2eeDH(kei.privateKey, erPub));
    let macSig;
    try { macSig = await si.decHash(flight2.slice(32)); } catch (_) { throw e2eeAuthError(); }
    const macDigest = await e2eeSha256(__E2EE_ENC__.encode('rc-nn-mac-v1\0'), hPre2);
    let macKey;
    try {
      macKey = await crypto.subtle.importKey('raw', macPubRaw, { name: 'Ed25519' }, false, ['verify']);
    } catch (_) {
      macKey = await crypto.subtle.importKey('raw', macPubRaw, { name: 'Ed25519' }, false, []);
    }
    let macOk = false;
    try { macOk = await crypto.subtle.verify({ name: 'Ed25519' }, macKey, macSig, macDigest); } catch (_) { macOk = false; }
    if (!macOk) throw e2eeAuthError();
    const [ik1, ik2] = await si.split();
    const hFinal = si.h.slice();
    conn.sendCS = { k: ik1, n: 0, keyObj: await crypto.subtle.importKey('raw', ik1, { name: 'AES-GCM' }, false, ['encrypt']) };
    conn.recvCS = { k: ik2, n: 0, keyObj: await crypto.subtle.importKey('raw', ik2, { name: 'AES-GCM' }, false, ['decrypt']) };
    phase = 'ready-wait';
    // Flight 3: device authentication, or in-channel enrollment after QR.
    let record = null;
    try { record = await loadDeviceKey(); } catch (_) { record = null; }
    // Tab closed mid-enrollment recovery (delta5 D5-02, delta6
    // gap A): a preserved enrolled backup whose capHash differs
    // from the current record's means staging/saving raced ahead
    // of the deferred pin commit (tab closed between durable save
    // and pin commit, or mid-staging) — restore the backup. A
    // completed enrollment deletes the backup, so this never
    // fires on the success path.
    if (!cfg.enroll && record && record.privateKey) {
      try {
        const bk = await loadKeyRecord('device-backup');
        if (bk && bk.privateKey && bk.deviceID &&
            (!record.deviceID || (bk.enrollCapHash && record.enrollCapHash !== bk.enrollCapHash))) {
          await saveKeyRecord('device', bk);
          await deleteKeyRecord('device-backup');
          record = bk;
        }
      } catch (_) { /* fall through with the staged record */ }
    }
    let devID = '';
    let enrolledNow = false;
    let pinCommitted = false;
    // An explicit QR enrollment (cfg.enroll) takes precedence over any
    // stored device record: after revocation the old record would auth
    // first, burn the live connection, and the one-shot enrollment
    // would never be consumed.
    if (!cfg.enroll && record && record.privateKey && record.deviceID) {
      devID = record.deviceID;
      const pre = e2eeCat(__E2EE_ENC__.encode('rc-nn-dev-v1\0'), hFinal, e2eeU32(cfg.bundleVersion));
      const sig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, record.privateKey, pre));
      await conn.sendFrame({ deviceId: devID, bundleVersion: cfg.bundleVersion, sig: b64uEncode(sig) });
    } else if (cfg.enroll && cfg.enroll.cap && cfg.enroll.secret) {
      enrolledNow = true;
      // Closure M09 delta3: keypair reuse is scoped to THIS
      // enrollment capability. Hash the capability (never store
      // it): a staged record (retry after lost ready) is reused;
      // an already-enrolled record is reused only when it was
      // enrolled under the SAME QR (hash match — idempotent
      // recovery); a NEW QR after revocation rotates to a fresh
      // keypair instead of resurrecting the revoked identity
      // (auth-rejected and device-cap-stranding otherwise).
      const capHashBytes = await e2eeSha256(__E2EE_ENC__.encode(cfg.enroll.cap));
      const capHash = Array.from(capHashBytes).map((b) => b.toString(16).padStart(2, '0')).join('');
      let kp = null;
      const reusable = record && record.privateKey && record.publicKey &&
        record.enrollCapHash && record.enrollCapHash === capHash;
      if (reusable) {
        kp = record;
      } else {
        kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
      }
      // Always reset deviceID: an enrollment (fresh QR or retry)
      // assigns a NEW id at ready — reusing a stale revoked
      // record's id here would silently keep the dead identity.
      // Retry-after-lost-ready has deviceID '' in storage anyway,
      // and the Mac returns the same id for the same pubkey.
      // Preserve the currently enrolled record before staging
      // overwrites it (delta5 D5-02): `record` still holds the
      // loaded identity here. On any failure below, the catch
      // restores the backup so a bogus/expired QR cannot strand
      // the browser. An existing backup from an earlier
      // interrupted attempt is never overwritten.
      if (!reusable && record && record.privateKey && record.deviceID) {
        // Fail closed (delta6 D5-02 gap B): never stage over the
        // enrolled identity without a durable backup. A backup
        // write failure aborts the enrollment BEFORE staging;
        // the previously enrolled record remains untouched.
        let bk = null;
        try { bk = await loadKeyRecord('device-backup'); } catch (_) { bk = null; }
        if (!bk) await saveKeyRecord('device-backup', record);
      }
      record = { privateKey: kp.privateKey, publicKey: kp.publicKey, deviceID: '', enrollCapHash: capHash };
      try {
        // Durable save BEFORE redeeming the enrollment: if this
        // throws we have consumed nothing and a retry is safe.
        // cfg.enroll is cleared only after ready + durable save,
        // so a lost ready never strands the phone at the device cap.
        // Conditional stage (closure M09): a racing tab's staged
        // retry key is adopted, never overwritten.
        record = await stageDeviceRecord(record);
        kp = record;
        const spki = new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey));
        const enroll = cfg.enroll;
        const capBytes = __E2EE_ENC__.encode(enroll.cap);
        const pre = e2eeCat(__E2EE_ENC__.encode('rc-nn-enroll-v1\0'), hFinal, e2eeU32(cfg.bundleVersion),
          e2eeU16(capBytes.length), capBytes, await e2eeSha256(spki));
        const sig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, pre));
        await conn.sendFrame({
          enroll: true, cap: enroll.cap, secret: enroll.secret, name: 'iPhone',
          spki: b64uEncode(spki), bundleVersion: cfg.bundleVersion, sig: b64uEncode(sig),
        });
      } catch (e) {
        await restoreDeviceBackup();
        throw e;
      }
    } else {
      throw e2eeAuthError();
    }
    // Stay in 'hs' phase until the ready frame has been consumed
    // via nextMsg: flipping to 'live' first would route the ready
    // frame through the live decrypt-and-deliver path and drop it
    // while nextMsg waits forever.
    try {
      const readyPt = await e2eeOpen(conn.recvCS.k, new Uint8Array(0), await nextMsg().catch(() => { throw e2eeAuthError(); }), conn.recvCS.n);
      conn.recvCS.n++;
      phase = 'live';
      clearTimeout(hsTimer);
      const ready = JSON.parse(__E2EE_DEC__.decode(readyPt));
      if (!ready || ready.type !== 'ready' || typeof ready.deviceId !== 'string') throw e2eeAuthError();
      // Closure M09 delta2: an adopted already-enrolled record
      // carries its OLD deviceID — enrollment completion must
      // always store the server-issued id from ready (identity
      // rotation on re-pair), never keep the stale one.
      if (record && (enrolledNow || !record.deviceID)) {
        record.deviceID = ready.deviceId;
        // Durable before success is reported or the enrollment is
        // dropped: a failed save fails the handshake (retry will
        // present the same staged key; the Mac redeems it
        // idempotently) instead of silently keeping an in-memory
        // key that a reload would lose.
        await saveDeviceRecord(record);
        if (enrolledNow) {
          // Deferred trust-transition pin commit (delta5 D5-02):
          // only NOW — enrollment redeemed server-side and the
          // device record durable — may boot.js CAS-commit the
          // new Mac/relay pin. A throw here fails the handshake
          // and the catch below restores the previous enrolled
          // device record (pin untouched unless it committed).
          if (__RC_COMMIT_PIN__) { await __RC_COMMIT_PIN__(); pinCommitted = true; }
          cfg.enroll = null;
          try { await deleteKeyRecord('device-backup'); } catch (_) {}
        }
      } else if (record) {
        devID = record.deviceID;
      }
    } catch (e) {
      if (enrolledNow && !pinCommitted) await restoreDeviceBackup();
      throw e;
    }
    // The socket may have closed while saveDeviceRecord was
    // pending (onclose already fired and will not fire again):
    // never hand a dead connection to ensureE2EE's cache.
    if (ws.readyState !== 1) throw e2eeTransportError();
    return conn;
  }
  function ensureE2EE() {
    if (e2eeConn) return Promise.resolve(e2eeConn);
    if (!e2eeConnPromise) {
      const gen = e2eeGen;
      e2eeConnPromise = e2eeHandshake().then((c) => {
        if (e2eeGen !== gen || c.ws.readyState !== 1) {
          // Reset raced the handshake (or the socket died as it
          // settled): discard instead of caching a stale conn.
          try { c.ws.close(); } catch (_) {}
          e2eeConnPromise = null;
          throw e2eeTransportError();
        }
        e2eeConn = c;
        return c;
      }).catch((e) => {
        if (e2eeGen === gen) e2eeConnPromise = null;
        throw e;
      });
    }
    return e2eeConnPromise;
  }

  async function api(path, options) {
    options = options || {};
    let conn;
    try {
      conn = await ensureE2EE();
    } catch (err) {
      if (err && err.authRequired) {
        clearAuthState();
        setNotice(authFailureNotice(true));
        throw new Error('Authentication required');
      }
      throw new Error('Connection lost — retrying.');
    }
    let op;
    const snap = /^\/api\/sessions\/([^/]+)\/snapshot$/.exec(path);
    if (path === '/api/sessions') {
      op = { op: 'list' };
    } else if (snap) {
      op = { op: 'snapshot', sessionId: decodeURIComponent(snap[1]) };
    } else {
      const e = new Error('HTTP 404');
      e.httpStatus = 404;
      throw e;
    }
    const res = await conn.request(op).catch((err) => {
      if (err && err.transport) throw new Error('Connection lost — retrying.');
      throw err;
    });
    if (res && res.status === 401) {
      clearAuthState();
      setNotice(authFailureNotice(true));
      throw new Error('Authentication required');
    }
    if (!res || !res.ok) {
      const e = new Error((res && res.error) || ('HTTP ' + ((res && res.status) || 0)));
      e.httpStatus = res && res.status;
      throw e;
    }
    if (op.op === 'list') return { sessions: Array.isArray(res.sessions) ? res.sessions : [], server: res.server };
    return res.snapshot;
  }
  function teardown() {
    if (streamAbort) {
      streamAbort = null;
      if (e2eeConn && currentId) {
        try { e2eeConn.sendForget({ op: 'unsubscribe', sessionId: currentId }); } catch (_) {}
      }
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

    const tok = { id };
    streamAbort = tok;
    const streamDead = () => streamAbort !== tok;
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
    (async () => {
      let conn;
      try {
        conn = await ensureE2EE();
      } catch (err) {
        if (streamDead()) return;
        if (err && err.authRequired) {
          teardown();
          clearAuthState();
          setNotice(authFailureNotice(true));
          return;
        }
        onStreamGone(false);
        return;
      }
      if (streamDead()) return;
      retryDelay = 1000;
      setStatus('connected', 'ok');
      conn.setStreamHandler((frame) => {
        if (streamDead()) return;
        if (!frame) return;
        if (frame.type === 'snapshot' && frame.sessionId === id) {
          applySnapshot(frame.snapshot);
        } else if (frame.type === 'unavailable' && frame.sessionId === id) {
          onStreamGone(true);
        } else if (frame.type === 'closed') {
          onStreamGone(false);
        }
      });
      try {
        const res = await conn.request({ op: 'subscribe', sessionId: id });
        if (streamDead()) return;
        if (res && res.status === 401) {
          teardown();
          clearAuthState();
          setNotice(authFailureNotice(true));
          return;
        }
        if (!res || !res.ok) onStreamGone(res && res.status === 404);
      } catch (_) {
        if (!streamDead()) onStreamGone(false);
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
    // Unsubscribe the PREVIOUS session first: teardown() acts on
    // currentId, so assigning the new id before connect() would
    // unsubscribe the new (never-subscribed) id and leak the old
    // subscription. connect()'s own teardown then no-ops.
    teardown();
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

  // --- New session from the dashboard (E2EE create op) ---------------------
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
    const payload = { op: 'create' };
    const name = newNameInput.value.trim();
    const cwd = newCwdInput.value.trim();
    const command = newCommandInput.value.trim();
    if (name) payload.name = name;
    if (cwd) payload.cwd = cwd;
    if (command) payload.command = command;
    newErrorEl.textContent = '';
    newCreateBtn.disabled = true;
    try {
      const conn = await ensureE2EE();
      payload.requestId = newRequestId();
      const res = await conn.request(payload);
      if (!res || !res.ok || !res.id) {
        if (res && res.status === 401) {
          clearAuthState();
          setNotice(authFailureNotice(true));
          newErrorEl.textContent = 'Authentication required — re-pair this device from your Mac with rc pair.';
          return;
        }
        newErrorEl.textContent = (res && res.error) || 'Could not create the session.';
        return;
      }
      newSessionForm.classList.add('hidden');
      newNameInput.value = '';
      newCwdInput.value = '';
      newCommandInput.value = '';
      await refresh(false);
      openSession(res.id);
    } catch (err) {
      if (err && err.authRequired) {
        clearAuthState();
        setNotice(authFailureNotice(true));
        newErrorEl.textContent = 'Authentication required — re-pair this device from your Mac with rc pair.';
        return;
      }
      newErrorEl.textContent = 'Connection lost — could not create the session. Check the dashboard before retrying.';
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
    e2eeGen++;
    if (e2eeConn && e2eeConn.ws) { try { e2eeConn.ws.close(); } catch (_) {} }
    e2eeConn = null;
    e2eeConnPromise = null;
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
    const m = /^\/api\/sessions\/([^/]+)\/(paste|keys)$/.exec(path);
    let res;
    try {
      const conn = await ensureE2EE();
      const op = { op: m[2], sessionId: decodeURIComponent(m[1]), requestId };
      if (payload && typeof payload.text === 'string') op.text = payload.text;
      if (payload && typeof payload.key === 'string') op.key = payload.key;
      res = await conn.request(op);
    } catch (err) {
      if (err && err.authRequired) {
        clearAuthState();
        setNotice(authFailureNotice(true));
        return { ok: false, uncertain: false };
      }
      setError('Delivery uncertain — connection lost. Check the terminal before retrying; input was not auto-retried.');
      setFeedback('', '');
      return { ok: false, uncertain: true };
    }
    if (res && res.status === 401) {
      clearAuthState();
      setNotice(authFailureNotice(true));
      return { ok: false, uncertain: false };
    }
    if (!res || !res.ok) {
      const msg = (res && typeof res.error === 'string' && res.error) || ('HTTP ' + ((res && res.status) || 0));
      const uncertain = msg.includes('uncertain');
      setError(msg);
      setFeedback(uncertain ? 'Uncertain — check the terminal before resending.' : 'Rejected.', 'err');
      return { ok: false, uncertain };
    }
    setError('');
    setFeedback(res.duplicate ? successMsg + ' (duplicate ignored).' : successMsg, 'ok');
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
