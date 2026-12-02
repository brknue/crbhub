'use strict';
// Tool 9: Hash Toolkit (compute common hashes + identify an unknown hash).
registerTool({
  id: 'hash',
  name: 'Hash Toolkit',
  icon: '#️⃣',
  desc: 'Compute MD5 / SHA-1 / SHA-256 / SHA-512 / SHA3 / CRC32 of any text, and identify the type of an unknown hash.',
  single: true,
  create(panel, api) {
    let last = null;
    const input = h('textarea', { class: 'field', rows: 3, placeholder: 'Type or paste text to hash…' });
    const output = h('div', { class: 'results' });
    const idIn = h('input', { class: 'field mono', placeholder: 'Paste a hash to identify it…' });
    const idOut = h('div', { class: 'results' });

    const compute = async () => {
      if (!input.value) { output.replaceChildren(); return; }
      const r = await window.nyx.net.hash(input.value);
      last = r;
      output.replaceChildren(...Object.entries(r).map(([algo, hex]) =>
        h('div', { class: 'hashrow' },
          h('span', { class: 'halgo' }, algo.toUpperCase()),
          h('input', { class: 'field mono', value: hex, readonly: true, onclick: (e) => e.target.select() }),
          Cyber.copyBtn(() => hex, 'Copy'))));
    };
    input.addEventListener('input', () => { clearTimeout(compute.t); compute.t = setTimeout(compute, 150); });

    const identify = async () => {
      if (!idIn.value.trim()) { idOut.replaceChildren(); return; }
      const r = await window.nyx.net.identify(idIn.value.trim());
      idOut.replaceChildren(h('div', { class: 'cyber-card' },
        Cyber.kv([['Length', r.length + ' chars'], ['Possible types', r.possible.length ? '' : 'Unknown format']]),
        r.possible.length ? h('div', { class: 'row' }, r.possible.map((p) => Cyber.badge(p, 'ok'))) : null));
    };
    idIn.addEventListener('input', () => { clearTimeout(identify.t); identify.t = setTimeout(identify, 150); });

    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, 'Hash Toolkit'),
      h('h2', {}, 'Compute hashes'),
      input, output,
      h('h2', {}, 'Identify a hash'),
      idIn, idOut,
      h('p', { class: 'note disclaimer' }, 'Hashing happens entirely on your PC — nothing is sent anywhere. Use this to verify downloads (compare the hash) or recognise a hash\'s algorithm. CrbHub does not crack password hashes.')));
    return {
      async exposure() {
        return [{ title: 'Hash Toolkit', rows: last ? [['MD5', last.md5], ['SHA-256', last.sha256]] : [['Sent online', 'Nothing']], note: 'All hashing is local.' }];
      },
    };
  },
});

// Tool 10: Encoder / Decoder (offline, CyberChef-lite). Base64, Hex, URL, HTML, Binary, ROT13, Morse, JWT.
registerTool({
  id: 'encoder',
  name: 'Encoder / Decoder',
  icon: '🔁',
  desc: 'Convert text between Base64, Hex, URL, HTML entities, Binary, ROT13, Morse, and decode JWTs. All offline.',
  single: true,
  create(panel, api) {
    const te = new TextEncoder();
    const td = new TextDecoder();
    const MORSE = { A: '.-', B: '-...', C: '-.-.', D: '-..', E: '.', F: '..-.', G: '--.', H: '....', I: '..', J: '.---', K: '-.-', L: '.-..', M: '--', N: '-.', O: '---', P: '.--.', Q: '--.-', R: '.-.', S: '...', T: '-', U: '..-', V: '...-', W: '.--', X: '-..-', Y: '-.--', Z: '--..', 0: '-----', 1: '.----', 2: '..---', 3: '...--', 4: '....-', 5: '.....', 6: '-....', 7: '--...', 8: '---..', 9: '----.', ' ': '/' };
    const UNMORSE = Object.fromEntries(Object.entries(MORSE).map(([k, v]) => [v, k]));

    const ops = {
      'Base64 encode': (s) => btoa(String.fromCharCode(...te.encode(s))),
      'Base64 decode': (s) => td.decode(Uint8Array.from(atob(s.trim()), (c) => c.charCodeAt(0))),
      'Hex encode': (s) => [...te.encode(s)].map((b) => b.toString(16).padStart(2, '0')).join(' '),
      'Hex decode': (s) => td.decode(Uint8Array.from(s.trim().replace(/0x/gi, '').match(/[0-9a-f]{2}/gi) || [], (h) => parseInt(h, 16))),
      'URL encode': (s) => encodeURIComponent(s),
      'URL decode': (s) => decodeURIComponent(s.replace(/\+/g, ' ')),
      'HTML entity encode': (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])),
      'HTML entity decode': (s) => { const d = document.createElement('textarea'); d.innerHTML = s; return d.value; },
      'Binary encode': (s) => [...te.encode(s)].map((b) => b.toString(2).padStart(8, '0')).join(' '),
      'Binary decode': (s) => td.decode(Uint8Array.from(s.trim().split(/\s+/).filter(Boolean), (b) => parseInt(b, 2))),
      'ROT13': (s) => s.replace(/[a-z]/gi, (c) => { const base = c <= 'Z' ? 65 : 97; return String.fromCharCode((c.charCodeAt(0) - base + 13) % 26 + base); }),
      'Morse encode': (s) => s.toUpperCase().split('').map((c) => MORSE[c] ?? '').filter(Boolean).join(' '),
      'Morse decode': (s) => s.trim().split(/\s+/).map((c) => UNMORSE[c] ?? '').join(''),
      'Reverse': (s) => [...s].reverse().join(''),
      'UPPERCASE': (s) => s.toUpperCase(),
      'lowercase': (s) => s.toLowerCase(),
      'JWT decode': (s) => {
        const [hd, pl] = s.trim().split('.');
        const dec = (p) => JSON.stringify(JSON.parse(td.decode(Uint8Array.from(atob(p.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0)))), null, 2);
        return 'HEADER:\n' + dec(hd) + '\n\nPAYLOAD:\n' + dec(pl) + '\n\n(signature not verified)';
      },
    };

    const sel = h('select', { class: 'field' }, Object.keys(ops).map((k) => h('option', { value: k }, k)));
    const input = h('textarea', { class: 'field', rows: 6, placeholder: 'Input…' });
    const output = h('textarea', { class: 'field mono', rows: 6, readonly: true, placeholder: 'Output…' });
    const run = () => {
      try { output.value = input.value ? String(ops[sel.value](input.value)) : ''; output.classList.remove('err'); }
      catch (e) { output.value = '⚠ ' + e.message; output.classList.add('err'); }
    };
    input.addEventListener('input', run);
    sel.addEventListener('change', run);

    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, 'Encoder / Decoder'),
      h('div', { class: 'row' }, h('label', {}, 'Operation'), sel,
        h('button', { class: 'btn ghost', onclick: () => { input.value = output.value; run(); } }, '↑ Use output as input'),
        Cyber.copyBtn(() => output.value, 'Copy output')),
      h('div', { class: 'grid2' },
        h('div', {}, h('label', {}, 'Input'), input),
        h('div', {}, h('label', {}, 'Output'), output)),
      h('p', { class: 'note disclaimer' }, 'Everything runs locally in the app. JWT decoding shows the token contents but does not verify the signature.')));
    return { exposure() { return [{ title: 'Encoder / Decoder', rows: [['Sent online', 'Nothing — fully offline']] }]; } };
  },
});
