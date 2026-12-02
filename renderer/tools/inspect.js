'use strict';
// Inspect: hidden-character/homoglyph detector, email header analyzer, image steganography. All offline.

// ---------------- Hidden-character & homoglyph detector ----------------
registerTool({
  id: 'unicode', name: 'Hidden Char Detector', icon: '👁️', single: true,
  desc: 'Find invisible characters, text-direction tricks and look-alike letters used in phishing. Offline.',
  create(panel) {
    const input = h('textarea', { class: 'field mono', rows: 4, placeholder: 'Paste text, a web address, or anything suspicious…', spellcheck: 'false' });
    const verdict = h('div', { class: 'json-status' });
    const hitsEl = h('div', { class: 'results' });
    const cleanOut = h('div', {});
    function run() {
      hitsEl.replaceChildren(); cleanOut.replaceChildren();
      const v = input.value;
      if (!v) { verdict.textContent = ''; verdict.className = 'json-status'; return; }
      const r = Kit.scanSuspicious(v);
      if (!r.hits.length && !r.mixed) { verdict.textContent = '✔ Clean — no hidden or look-alike characters found.'; verdict.className = 'json-status ok'; return; }
      verdict.textContent = `⚠ ${r.hits.length} suspicious character(s) found${r.mixed ? ' · mixes alphabets: ' + r.scripts.join(' + ') : ''}`;
      verdict.className = 'json-status bad';
      if (r.mixed) hitsEl.append(h('div', { class: 'cyber-card' }, h('b', {}, 'Mixed alphabets: '), 'This text combines ' + r.scripts.join(' and ') + '. Real web addresses almost never do — this is the #1 trick for fake links.'));
      r.hits.slice(0, 300).forEach((hh) => hitsEl.append(h('div', { class: 'cyber-card uni-hit' }, Cyber.kv([
        ['Position', String(hh.i)], ['Code point', hh.code], ['Type', hh.kind], ['What it is', hh.why],
      ]))));
      // cleaned version (strip invisibles/bidi, map homoglyphs back to ASCII)
      let cleaned = '';
      const H = { 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x' };
      for (const ch of v) { if (/[​‌‍﻿⁠­‪-‮⁦-⁩]/.test(ch)) continue; cleaned += H[ch] || ch; }
      cleanOut.append(h('h2', {}, 'Cleaned / normalised'), h('div', { class: 'row' }, h('input', { class: 'field mono', readonly: true, value: cleaned }), Cyber.copyBtn(() => cleaned, '⧉')));
    }
    input.addEventListener('input', run);
    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, '👁️ Hidden Character Detector'),
      h('p', { class: 'sub' }, 'Reveals characters you cannot see and letters disguised as other letters — the tricks behind fake links and spoofed messages.'),
      input, verdict, hitsEl, cleanOut,
      h('p', { class: 'note disclaimer' }, 'Checked entirely on your PC. Useful before clicking a link or trusting a copied address.')));
    return { exposure() { return [{ title: 'Hidden Char Detector', rows: [['Sent online', 'Nothing — fully offline']] }]; } };
  },
});

// ---------------- Email header analyzer ----------------
registerTool({
  id: 'eml', name: 'Email Analyzer', icon: '📧', single: true,
  desc: 'Trace where an email really came from and whether anti-spoofing checks passed. Offline.',
  create(panel) {
    const input = h('textarea', { class: 'field mono', rows: 8, placeholder: 'Paste the raw email headers here (in your mail app: "Show original" / "View source" / "Show headers")…', spellcheck: 'false' });
    const out = h('div', { class: 'results' });
    const badge = (label, val) => {
      const kind = val === 'pass' ? 'ok' : (val === 'fail' || val === 'softfail') ? 'warn' : '';
      return Cyber.badge(`${label}: ${val}`, kind);
    };
    function run() {
      out.replaceChildren();
      if (!input.value.trim()) return;
      const p = Kit.parseHeaders(input.value);
      const overall = p.flags.length ? { t: `⚠ ${p.flags.length} warning(s) — treat this message with caution`, c: 'bad' }
        : (p.auth.spf === 'pass' || p.auth.dkim === 'pass') ? { t: '✔ Anti-spoofing checks look OK', c: 'ok' }
          : { t: 'No authentication results found — cannot confirm the sender', c: '' };
      out.append(h('div', { class: 'json-status ' + overall.c }, overall.t));
      out.append(h('div', { class: 'cyber-card' },
        h('div', { class: 'row', style: 'margin:0 0 10px' }, badge('SPF', p.auth.spf), badge('DKIM', p.auth.dkim), badge('DMARC', p.auth.dmarc)),
        Cyber.kv([['From', p.summary.from], ['Return-Path', p.summary.returnPath], ['Reply-To', p.summary.replyTo], ['To', p.summary.to], ['Subject', p.summary.subject], ['Date', p.summary.date], ['Message-ID', p.summary.messageId]])));
      if (p.flags.length) out.append(h('div', { class: 'cyber-card' }, h('b', {}, '⚠ Red flags'), h('ul', { class: 'help-list' }, p.flags.map((f) => h('li', {}, f)))));
      out.append(h('div', { class: 'cyber-card' }, h('b', {}, `Delivery path (${p.hopCount} hop${p.hopCount === 1 ? '' : 's'}, oldest first)`),
        p.hops.length ? h('div', { class: 'hop-list' }, p.hops.map((hop, i) => h('div', { class: 'hop' },
          h('span', { class: 'hop-n' }, String(i + 1)),
          h('div', {}, h('div', {}, h('b', {}, 'from '), hop.from || '(not stated)', h('b', {}, '  by '), hop.by || '(not stated)'), hop.when ? h('div', { class: 'note' }, hop.when) : null)))) : h('p', { class: 'note' }, 'No Received headers found.')));
    }
    input.addEventListener('input', () => { clearTimeout(run.t); run.t = setTimeout(run, 150); });
    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, '📧 Email Header Analyzer'),
      h('p', { class: 'sub' }, 'Paste the raw headers of a suspicious email to see who really sent it.'),
      input, out,
      h('p', { class: 'note disclaimer' }, 'Parsed entirely on your PC — the email is not uploaded. SPF/DKIM/DMARC are the standard anti-spoofing checks; a fail, or a From that does not match the sending server, is a sign of a fake.')));
    return { exposure() { return [{ title: 'Email Analyzer', rows: [['Sent online', 'Nothing — fully offline']] }]; } };
  },
});

// ---------------- Image steganography ----------------
registerTool({
  id: 'steg', name: 'Image Steganography', icon: '🖼️', single: true,
  desc: 'Hide a secret message inside an image, or reveal one hidden the same way. Offline.',
  create(panel, api) {
    let imageData = null, canvas = null;
    const preview = h('img', { class: 'steg-preview' });
    const fileInfo = h('p', { class: 'note' }, 'No image loaded.');
    const msg = h('textarea', { class: 'field', rows: 3, placeholder: 'Secret message to hide…' });
    const result = h('div', { class: 'results' });
    const fileIn = h('input', { type: 'file', accept: 'image/png,image/jpeg,image/webp,image/bmp', style: 'display:none' });
    const cap = h('span', { class: 'note' });

    function loadFile(file) {
      const fr = new FileReader();
      fr.onload = () => {
        const img = new Image();
        img.onload = () => {
          canvas = document.createElement('canvas'); canvas.width = img.naturalWidth; canvas.height = img.naturalHeight;
          const ctx = canvas.getContext('2d'); ctx.drawImage(img, 0, 0);
          imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
          preview.src = fr.result;
          const capBytes = Kit.stegCapacityBytes(imageData.data.length);
          fileInfo.textContent = `Loaded ${img.naturalWidth}×${img.naturalHeight} image.`;
          cap.textContent = `Can hide up to ~${capBytes.toLocaleString()} characters.`;
          result.replaceChildren();
          // auto-reveal if it already carries a message
          const found = Kit.stegExtract(imageData.data);
          if (found != null) result.append(h('div', { class: 'json-status ok' }, '✔ This image already contains a hidden message — see "Reveal" below.'));
        };
        img.onerror = () => api.toast('Could not read that image.');
        img.src = fr.result;
      };
      fr.readAsDataURL(file);
    }
    fileIn.addEventListener('change', () => { if (fileIn.files[0]) loadFile(fileIn.files[0]); });

    const hide = () => {
      result.replaceChildren();
      if (!imageData) return api.toast('Load an image first.');
      if (!msg.value) return api.toast('Type a message to hide.');
      try {
        const copy = new ImageData(new Uint8ClampedArray(imageData.data), imageData.width, imageData.height);
        Kit.stegEmbed(copy.data, Kit.toBytes(msg.value));
        const c2 = document.createElement('canvas'); c2.width = copy.width; c2.height = copy.height;
        c2.getContext('2d').putImageData(copy, 0, 0);
        const url = c2.toDataURL('image/png'); // PNG is lossless, so the hidden bits survive
        result.append(h('div', { class: 'json-status ok' }, '✔ Message hidden. Download the image below — it looks identical but carries your message.'),
          h('div', { class: 'row' }, h('a', { class: 'btn', href: url, download: 'crbhub-hidden.png' }, '⬇ Download image with hidden message')),
          h('img', { class: 'steg-preview', src: url }));
      } catch (e) { result.append(h('div', { class: 'json-status bad' }, '⚠ ' + e.message)); }
    };
    const reveal = () => {
      result.replaceChildren();
      if (!imageData) return api.toast('Load an image first.');
      const found = Kit.stegExtract(imageData.data);
      if (found == null) result.append(h('div', { class: 'json-status' }, 'No hidden message found in this image (or it was hidden with a different method).'));
      else result.append(h('div', { class: 'json-status ok' }, '✔ Hidden message found:'), h('div', { class: 'row' }, h('textarea', { class: 'field', rows: 3, readonly: true, value: found }), Cyber.copyBtn(() => found, '⧉')));
    };

    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, '🖼️ Image Steganography'),
      h('p', { class: 'sub' }, 'Hide a message inside a picture, invisible to the eye. Share the picture; only this tool can read the message back.'),
      h('div', { class: 'row' }, h('button', { class: 'btn', onclick: () => fileIn.click() }, '📁 Load image'), fileInfo, cap), fileIn,
      preview,
      h('h2', {}, 'Hide a message'),
      msg, h('div', { class: 'row' }, h('button', { class: 'btn', onclick: hide }, '🔒 Hide in image')),
      h('h2', {}, 'Reveal a message'),
      h('div', { class: 'row' }, h('button', { class: 'btn ghost', onclick: reveal }, '🔓 Reveal hidden message')),
      result,
      h('p', { class: 'note disclaimer' }, 'Everything runs in the app on your PC — the image is never uploaded. The output is always a PNG (lossless), so the hidden data survives. This hides a message in plain sight; it is not encryption. For real secrecy, encrypt the message first (Encoder or Vault) and hide the result.')));
    return { exposure() { return [{ title: 'Image Steganography', rows: [['Sent online', 'Nothing — fully offline']] }]; } };
  },
});
