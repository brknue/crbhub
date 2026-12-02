'use strict';
// File & clipboard tools: checksum/verify, file encryptor, metadata stripper, clipboard shredder.
// All processing happens on your PC. The only thing shown is a saved-file path.

function fmtBytes(n) { if (n == null) return ''; const u = ['B', 'KB', 'MB', 'GB']; let i = 0; while (n >= 1024 && i < 3) { n /= 1024; i++; } return (i ? n.toFixed(1) : n) + ' ' + u[i]; }

// ---------------- File checksum / verify ----------------
registerTool({
  id: 'checksum', name: 'Checksum Verifier', icon: '🧮', single: true,
  desc: 'Compute a file\'s MD5/SHA-1/SHA-256 and verify it matches an expected hash. Offline.',
  create(panel, api) {
    let hashes = null;
    const bar = h('div', { class: 'progressbar' }); const barFill = h('div', {}); bar.append(barFill);
    const out = h('div', { class: 'results' });
    const expect = h('input', { class: 'field mono', placeholder: 'Paste the expected hash here to verify (optional)…', spellcheck: 'false' });
    const matchEl = h('div', { class: 'json-status' });
    const off = window.nyx.fileops.onProgress(({ frac }) => { barFill.style.width = Math.round(frac * 100) + '%'; });

    function showCompare() {
      matchEl.textContent = ''; matchEl.className = 'json-status';
      if (!hashes || !expect.value.trim()) return;
      const e = expect.value.trim().toLowerCase().replace(/[^0-9a-f]/g, '');
      let hit = null;
      for (const a of ['md5', 'sha1', 'sha256']) if (hashes[a].toLowerCase() === e) hit = a.toUpperCase();
      if (hit) { matchEl.textContent = `✔ MATCH — the file's ${hit} equals the expected hash. The file is authentic and unaltered.`; matchEl.className = 'json-status ok'; }
      else { matchEl.textContent = '⚠ NO MATCH — this hash does not match the file. The file may be corrupted, incomplete, or tampered with.'; matchEl.className = 'json-status bad'; }
    }
    expect.addEventListener('input', showCompare);

    const run = async () => {
      out.replaceChildren(); matchEl.textContent = ''; barFill.style.width = '0';
      const r = await window.nyx.fileops.hash();
      if (!r) return api.toast('No file chosen.');
      hashes = r;
      out.append(h('div', { class: 'cyber-card' }, Cyber.kv([['File', r.file], ['Size', fmtBytes(r.size)]]),
        ...['md5', 'sha1', 'sha256'].map((a) => h('div', { class: 'hashrow' }, h('span', { class: 'halgo' }, a.toUpperCase()), h('input', { class: 'field mono', value: r[a], readonly: true, onclick: (e) => e.target.select() }), Cyber.copyBtn(() => r[a], 'Copy')))));
      showCompare();
    };

    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, '🧮 Checksum Verifier'),
      h('p', { class: 'sub' }, 'Confirm a download is genuine and unaltered by comparing its fingerprint to the one the publisher lists.'),
      h('div', { class: 'row' }, h('button', { class: 'btn', onclick: run }, '📁 Choose file & compute')), bar,
      out,
      h('h2', {}, 'Verify against an expected hash'),
      expect, matchEl,
      h('p', { class: 'note disclaimer' }, 'The file is read only on your PC; nothing is uploaded. Paste the checksum from a download page (any of MD5/SHA-1/SHA-256) to check it matches.')));
    return { destroy() { off && off(); }, exposure() { return [{ title: 'Checksum Verifier', rows: [['Sent online', 'Nothing — fully local']] }]; } };
  },
});

// ---------------- File encryptor ----------------
registerTool({
  id: 'filecrypt', name: 'File Encryptor', icon: '🔐', single: true,
  desc: 'Lock any file with a password (AES-256-GCM). Only the right password can open it. Offline.',
  create(panel, api) {
    const pw = h('input', { class: 'field mono', type: 'password', placeholder: 'Password…' });
    const show = h('input', { type: 'checkbox' });
    show.addEventListener('change', () => { pw.type = show.checked ? 'text' : 'password'; });
    const out = h('div', { class: 'results' });
    const busy = (b) => { encBtn.disabled = decBtn.disabled = b; };
    const result = (title, r) => out.replaceChildren(h('div', { class: 'json-status ok' }, title), h('div', { class: 'cyber-card' }, Cyber.kv([['Saved to', r.out], ['Size', fmtBytes(r.size)]])));
    const encBtn = h('button', { class: 'btn' }, '🔒 Encrypt a file');
    const decBtn = h('button', { class: 'btn ghost' }, '🔓 Decrypt a file');
    encBtn.addEventListener('click', async () => {
      if (pw.value.length < 4) return api.toast('Enter a password (at least 4 characters) first.');
      busy(true); out.replaceChildren(h('p', { class: 'note' }, 'Encrypting…'));
      try { const r = await window.nyx.fileops.encrypt(pw.value); if (!r) { out.replaceChildren(); return api.toast('Cancelled.'); } result('✔ Encrypted. The original is untouched — keep or delete it as you wish.', r); }
      catch (e) { out.replaceChildren(h('div', { class: 'json-status bad' }, '⚠ ' + Cyber.clean(e))); }
      busy(false);
    });
    decBtn.addEventListener('click', async () => {
      if (!pw.value) return api.toast('Enter the password first.');
      busy(true); out.replaceChildren(h('p', { class: 'note' }, 'Decrypting…'));
      try { const r = await window.nyx.fileops.decrypt(pw.value); if (!r) { out.replaceChildren(); return api.toast('Cancelled.'); } result('✔ Decrypted and saved.', r); }
      catch (e) { out.replaceChildren(h('div', { class: 'json-status bad' }, '⚠ ' + Cyber.clean(e))); }
      busy(false);
    });

    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, '🔐 File Encryptor'),
      h('p', { class: 'sub' }, 'Scramble a file so only your password can unlock it. Good before backing up or emailing something sensitive.'),
      h('div', { class: 'row' }, pw), h('label', { class: 'opt', style: 'margin-top:6px' }, show, 'Show password'),
      h('div', { class: 'row', style: 'margin-top:12px' }, encBtn, decBtn),
      out,
      h('div', { class: 'warnbox' }, '⚠ There is no password recovery. If you forget the password, the file is gone for good — that is the point of real encryption.'),
      h('p', { class: 'note disclaimer' }, 'AES-256-GCM with a key stretched from your password (scrypt). Everything happens on your PC; the password and file are never sent anywhere. Encrypted files use the .crbenc extension.')));
    return { exposure() { return [{ title: 'File Encryptor', rows: [['Method', 'AES-256-GCM (local)'], ['Sent online', 'Nothing']] }]; } };
  },
});

// ---------------- Metadata stripper ----------------
registerTool({
  id: 'exif', name: 'Metadata Stripper', icon: '🧽', single: true,
  desc: 'Remove hidden metadata (GPS location, camera, timestamps, author) from JPEG/PNG images. Offline.',
  create(panel, api) {
    const out = h('div', { class: 'results' });
    const run = async () => {
      out.replaceChildren(h('p', { class: 'note' }, 'Working…'));
      try {
        const r = await window.nyx.fileops.strip();
        if (!r) { out.replaceChildren(); return api.toast('No image chosen.'); }
        out.replaceChildren(
          h('div', { class: 'json-status ok' }, r.removed.length ? `✔ Removed ${r.removed.length} metadata block(s) — ${fmtBytes(r.removedBytes)} of hidden data.` : '✔ Done — this image had no removable metadata.'),
          h('div', { class: 'cyber-card' }, Cyber.kv([['Cleaned copy saved to', r.out], ['Type', r.kind], ['Before', fmtBytes(r.before)], ['After', fmtBytes(r.after)],
            ['Removed', r.removed.length ? r.removed.map((d) => d.marker).join(', ') : 'nothing found']])));
      } catch (e) { out.replaceChildren(h('div', { class: 'json-status bad' }, '⚠ ' + Cyber.clean(e))); }
    };
    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, '🧽 Metadata Stripper'),
      h('p', { class: 'sub' }, 'Photos often carry GPS coordinates, your camera/phone model and timestamps. Strip them before sharing a picture online.'),
      h('div', { class: 'row' }, h('button', { class: 'btn', onclick: run }, '📁 Choose image & clean')),
      out,
      h('p', { class: 'note disclaimer' }, 'Saves a cleaned copy (your original is left untouched). Removes EXIF/XMP/IPTC and comments from JPEG, and text/time/EXIF chunks from PNG, while keeping colour profiles so the picture looks the same. Fully offline.')));
    return { exposure() { return [{ title: 'Metadata Stripper', rows: [['Sent online', 'Nothing — fully local']] }]; } };
  },
});

// ---------------- Clipboard shredder ----------------
registerTool({
  id: 'clip', name: 'Clipboard Shredder', icon: '📋', single: true,
  desc: 'Wipe whatever is on your clipboard, and optionally auto-clear it on a timer. Offline.',
  create(panel, api) {
    let timer = null;
    const status = h('div', { class: 'json-status' });
    const clearNow = async () => { await window.nyx.clearClipboard(); status.textContent = '✔ Clipboard cleared at ' + new Date().toLocaleTimeString(); status.className = 'json-status ok'; };
    const autoSel = h('select', { class: 'field' }, [['0', 'Off'], ['30', 'every 30 seconds'], ['60', 'every minute'], ['300', 'every 5 minutes']].map(([v, l]) => h('option', { value: v }, l)));
    autoSel.addEventListener('change', () => {
      clearInterval(timer); timer = null;
      const s = +autoSel.value;
      if (s) { timer = setInterval(clearNow, s * 1000); status.textContent = `Auto-clear on: wiping ${autoSel.selectedOptions[0].textContent}.`; status.className = 'json-status ok'; }
      else { status.textContent = 'Auto-clear off.'; status.className = 'json-status'; }
    });
    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, '📋 Clipboard Shredder'),
      h('p', { class: 'sub' }, 'Passwords and codes you copy often sit on the clipboard long after you need them — any app can read them. Wipe it on demand or on a timer.'),
      h('div', { class: 'row' }, h('button', { class: 'btn', onclick: clearNow }, '🧹 Clear clipboard now')),
      h('div', { class: 'row', style: 'margin-top:12px' }, h('label', {}, 'Auto-clear'), autoSel),
      status,
      h('p', { class: 'note disclaimer' }, 'Overwrites the clipboard with random data, then empties it. Note: Windows Clipboard History (Win+V), if you have it on, keeps its own copies — clear that from its own panel.')));
    return { destroy() { clearInterval(timer); }, exposure() { return [{ title: 'Clipboard Shredder', rows: [['Auto-clear', timer ? 'on' : 'off'], ['Sent online', 'Nothing']] }]; } };
  },
});
