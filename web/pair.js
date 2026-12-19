(() => {
  'use strict';

  const form = document.getElementById('pairForm');
  const nameInput = document.getElementById('deviceName');
  const button = document.getElementById('enroll');
  const statusEl = document.getElementById('pairStatus');
  const errorEl = document.getElementById('pairError');

  let code = '';
  try {
    const raw = window.location.hash ? window.location.hash.slice(1) : '';
    code = raw.startsWith('code=') ? decodeURIComponent(raw.slice(5)) : decodeURIComponent(raw);
  } catch (_) {
    code = '';
  }
  // The single-use capability lives in the path (/pair/<capability>). Keep
  // it only in memory, then scrub both the fragment secret and the
  // capability out of the address bar and history entry right away.
  let capability = '';
  try {
    capability = decodeURIComponent((window.location.pathname.split('/')[2]) || '');
  } catch (_) {
    capability = '';
  }
  if (window.history && window.history.replaceState) {
    window.history.replaceState(null, '', '/pair');
  }
  if (!capability) {
    errorEl.textContent = 'Enrollment link invalid. Run rc pair on your Mac and open the new one-time link.';
    button.disabled = true;
    return;
  }
  if (!nameInput.value || nameInput.value === 'Device') {
    if (/iPhone/i.test(navigator.userAgent)) nameInput.value = 'iPhone';
    else if (/iPad/i.test(navigator.userAgent)) nameInput.value = 'iPad';
  }
  if (!code) {
    errorEl.textContent = 'Enrollment code missing. Run rc pair on your Mac and open the new one-time link.';
    button.disabled = true;
    return;
  }
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const name = nameInput.value.trim();
    if (!name) {
      errorEl.textContent = 'Enter a device name.';
      return;
    }
    button.disabled = true;
    errorEl.textContent = '';
    statusEl.textContent = 'Enrolling…';
    try {
      const res = await fetch('/enroll/' + encodeURIComponent(capability), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-RC-CSRF': '1' },
        body: JSON.stringify({ code, name })
      });
      let data = null;
      try { data = await res.json(); } catch (_) { /* ignore */ }
      if (!res.ok) {
        // The server answers every invalid enrollment identically; say the
        // same to the user whatever the precise cause was.
        errorEl.textContent = res.status === 404
          ? 'This enrollment link is invalid or expired. Run rc pair on your Mac and open the new one-time link.'
          : ((data && data.error) ? data.error : ('Enrollment failed (HTTP ' + res.status + ')'));
        statusEl.textContent = '';
        button.disabled = false;
        return;
      }
      code = '';
      statusEl.textContent = 'Paired. Opening rc…';
      window.location.replace('/');
    } catch (_) {
      errorEl.textContent = 'Could not reach rc. Check your connection and try again with a new pair link if needed.';
      statusEl.textContent = '';
      button.disabled = false;
    }
  });
})();
