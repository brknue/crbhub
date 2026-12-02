'use strict';
// Secrets & Keys: password generator, passphrase generator, strength checker, 2FA codes, UUID/token generator.
// Everything is computed locally with a cryptographic random source. Nothing is ever sent or written to disk.

function strengthColor(bits) { return bits < 40 ? 'var(--bad)' : bits < 70 ? 'var(--warn)' : 'var(--ok)'; }
function strengthLabel(bits) { return bits < 28 ? 'Very weak' : bits < 40 ? 'Weak' : bits < 60 ? 'Fair' : bits < 80 ? 'Strong' : 'Very strong'; }

// ---------------- Password generator ----------------
registerTool({
  id: 'pwgen', name: 'Password Generator', icon: '🔑', single: true,
  desc: 'Create strong, truly-random passwords locally with a cryptographic random source.',
  create(panel) {
    const SETS = {
      lower: 'abcdefghijkmnpqrstuvwxyz', upper: 'ABCDEFGHJKLMNPQRSTUVWXYZ',
      digits: '23456789', symbols: '!@#$%^&*()-_=+[]{};:,.?/', ambig: 'il1Lo0O',
    };
    const state = { len: 20, lower: true, upper: true, digits: true, symbols: true, avoidAmbig: true };
    const out = h('input', { class: 'field mono', readonly: true, style: 'font-size:18px' });
    const meter = h('div', {}); const meterFill = h('div', {}); meter.className = 'meter'; meter.append(meterFill);
    const info = h('p', { class: 'note' });

    function pool() {
      let p = '';
      if (state.lower) p += SETS.lower + (state.avoidAmbig ? '' : 'ilo');
      if (state.upper) p += SETS.upper + (state.avoidAmbig ? '' : 'ILO');
      if (state.digits) p += SETS.digits + (state.avoidAmbig ? '' : '01');
      if (state.symbols) p += SETS.symbols;
      return p;
    }
    function gen() {
      const p = pool();
      if (!p) { out.value = ''; info.textContent = 'Pick at least one character type.'; meterFill.style.width = '0'; return; }
      // guarantee at least one of each selected class, then fill, then shuffle
      const chars = [];
      const classes = [];
      if (state.lower) classes.push(SETS.lower);
      if (state.upper) classes.push(SETS.upper);
      if (state.digits) classes.push(SETS.digits);
      if (state.symbols) classes.push(SETS.symbols);
      for (const c of classes) chars.push(c[Kit.randInt(c.length)]);
      while (chars.length < state.len) chars.push(p[Kit.randInt(p.length)]);
      Kit.shuffle(chars);
      out.value = chars.slice(0, state.len).join('');
      const bits = Kit.entropyBits(state.len, p.length);
      meterFill.style.width = Math.min(100, bits / 128 * 100) + '%';
      meterFill.style.background = strengthColor(bits);
      info.textContent = `${strengthLabel(bits)} · ${bits} bits of entropy · an offline attacker needs ~${Kit.crackTime(bits)} to crack it.`;
    }
    const chk = (key, label) => {
      const box = h('input', { type: 'checkbox', checked: state[key] });
      box.addEventListener('change', () => { state[key] = box.checked; gen(); });
      return h('label', { class: 'opt' }, box, label);
    };
    const lenInput = h('input', { type: 'range', min: 6, max: 64, value: state.len, class: 'slider' });
    const lenVal = h('b', {}, String(state.len));
    lenInput.addEventListener('input', () => { state.len = +lenInput.value; lenVal.textContent = lenInput.value; gen(); });

    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, '🔑 Password Generator'),
      h('p', { class: 'sub' }, 'Strong random passwords, generated on your PC. Nothing is sent or saved.'),
      h('div', { class: 'gen' }, out, Cyber.copyBtn(() => out.value, '⧉ Copy')),
      h('div', { class: 'row', style: 'margin-top:6px' }, h('button', { class: 'btn', onclick: gen }, '↻ New password')),
      meter, info,
      h('h2', {}, 'Length'),
      h('div', { class: 'row' }, lenInput, h('span', {}, 'Length: ', lenVal)),
      h('h2', {}, 'Include'),
      h('div', { class: 'optgrid' }, chk('lower', 'Lowercase a–z'), chk('upper', 'Uppercase A–Z'), chk('digits', 'Digits 0–9'), chk('symbols', 'Symbols !@#…'), chk('avoidAmbig', 'Avoid look-alikes (il1Lo0O)')),
      h('p', { class: 'note disclaimer' }, 'Uses crypto.getRandomValues — the same secure randomness browsers use for keys. Each character is chosen without bias. Copied passwords clear from the clipboard after 30 seconds.')));
    gen();
    return { exposure() { return [{ title: 'Password Generator', rows: [['Sent online', 'Nothing — fully local']] }]; } };
  },
});

// ---------------- Passphrase generator ----------------
registerTool({
  id: 'passphrase', name: 'Passphrase Generator', icon: '🧩', single: true,
  desc: 'Memorable word-based passphrases (e.g. Brave-Otter-Lamp-42) — easy to remember, hard to crack.',
  create(panel) {
    const state = { count: 5, number: true, cap: true, sep: '-' };
    const out = h('input', { class: 'field mono', readonly: true, style: 'font-size:18px' });
    const info = h('p', { class: 'note' });
    function gen() {
      const r = Kit.passphrase(state.count, { number: state.number, cap: state.cap, sep: state.sep });
      out.value = r.phrase;
      info.textContent = `${strengthLabel(r.bits)} · ${r.bits} bits · ~${Kit.crackTime(r.bits)} to crack. Picked from ${Kit.WORDS.length} words.`;
    }
    const countSel = h('select', { class: 'field' }, [3, 4, 5, 6, 7, 8].map((n) => h('option', { value: n }, n + ' words')));
    countSel.value = String(state.count);
    countSel.addEventListener('change', () => { state.count = +countSel.value; gen(); });
    const sepSel = h('select', { class: 'field' }, [['-', 'dash -'], ['.', 'dot .'], ['_', 'underscore _'], [' ', 'space']].map(([v, l]) => h('option', { value: v }, l)));
    sepSel.addEventListener('change', () => { state.sep = sepSel.value; gen(); });
    const chk = (key, label) => { const b = h('input', { type: 'checkbox', checked: state[key] }); b.addEventListener('change', () => { state[key] = b.checked; gen(); }); return h('label', { class: 'opt' }, b, label); };

    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, '🧩 Passphrase Generator'),
      h('p', { class: 'sub' }, 'Random real words are far easier to remember than symbols, and several of them are very strong.'),
      h('div', { class: 'gen' }, out, Cyber.copyBtn(() => out.value, '⧉ Copy')),
      h('div', { class: 'row', style: 'margin-top:6px' }, h('button', { class: 'btn', onclick: gen }, '↻ New passphrase')),
      info,
      h('h2', {}, 'Options'),
      h('div', { class: 'row' }, countSel, sepSel),
      h('div', { class: 'optgrid', style: 'margin-top:10px' }, chk('cap', 'Capitalise words'), chk('number', 'Add a number')),
      h('p', { class: 'note disclaimer' }, 'Words are chosen with a cryptographic random source from a built-in list. The bits figure is the true strength of the generator — 60+ bits is strong; use more words for more.')));
    gen();
    return { exposure() { return [{ title: 'Passphrase Generator', rows: [['Sent online', 'Nothing — fully local']] }]; } };
  },
});

// ---------------- Password strength checker ----------------
registerTool({
  id: 'pwcheck', name: 'Password Strength', icon: '🛡️', single: true,
  desc: 'Estimate how strong a password is and what weakens it — checked entirely on your PC.',
  create(panel) {
    const COMMON = new Set(['password', 'qwerty', 'letmein', 'admin', 'welcome', 'iloveyou', 'monkey', 'dragon', 'football', 'login', 'abc123', 'password1', 'qwerty123', '111111', '123456', '12345678', '123456789', 'password123', 'sunshine', 'princess']);
    const input = h('input', { class: 'field mono', type: 'password', placeholder: 'Type or paste a password to test…' });
    const showBox = h('input', { type: 'checkbox' });
    const meter = h('div', { class: 'meter' }); const fill = h('div', {}); meter.append(fill);
    const label = h('div', { style: 'font-weight:700;margin-top:8px' });
    const stat = h('p', { class: 'note' });
    const warns = h('ul', { class: 'help-list' });
    showBox.addEventListener('change', () => { input.type = showBox.checked ? 'text' : 'password'; });

    function poolFor(pw) {
      let p = 0;
      if (/[a-z]/.test(pw)) p += 26;
      if (/[A-Z]/.test(pw)) p += 26;
      if (/[0-9]/.test(pw)) p += 10;
      if (/[^a-zA-Z0-9]/.test(pw)) p += 33;
      return p;
    }
    function analyse(pw) {
      const notes = [];
      if (!pw) return { bits: 0, notes: ['Enter a password above.'] };
      let bits = Kit.entropyBits(pw.length, poolFor(pw) || 1);
      const lower = pw.toLowerCase();
      if (COMMON.has(lower)) { bits = Math.min(bits, 10); notes.push('⚠ This is one of the most common passwords in the world — attackers try it first.'); }
      if (pw.length < 8) notes.push('⚠ Too short — use at least 12 characters.');
      else if (pw.length < 12) notes.push('• Short — 12+ characters is much safer.');
      if (!/[A-Z]/.test(pw)) notes.push('• No uppercase letters.');
      if (!/[0-9]/.test(pw)) notes.push('• No digits.');
      if (!/[^a-zA-Z0-9]/.test(pw)) notes.push('• No symbols.');
      if (/^(.)\1+$/.test(pw)) { bits = Math.min(bits, 8); notes.push('⚠ Just one repeated character.'); }
      if (/(.)\1{2,}/.test(pw)) { bits -= 8; notes.push('• Repeated characters (aaa, 111) are weak.'); }
      if (/(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef|qwer|wert|erty|asdf)/i.test(pw)) { bits -= 12; notes.push('• Contains a sequence or keyboard run (1234, qwer) — easy to guess.'); }
      for (const w of Kit.WORDS) { if (w.length >= 4 && lower.includes(w) && w.length / pw.length > 0.5) { bits -= 6; notes.push(`• Built around the dictionary word "${w}".`); break; } }
      if (/^\d+$/.test(pw)) { bits = Math.min(bits, pw.length * 3.3); notes.push('• Digits only — add letters and symbols.'); }
      bits = Math.max(0, +bits.toFixed(1));
      if (!notes.length) notes.push('✔ No obvious weaknesses found.');
      return { bits, notes };
    }
    function run() {
      const { bits, notes } = analyse(input.value);
      fill.style.width = Math.min(100, bits / 128 * 100) + '%';
      fill.style.background = strengthColor(bits);
      label.textContent = input.value ? `${strengthLabel(bits)} — ${bits} bits` : '';
      label.style.color = strengthColor(bits);
      stat.textContent = input.value ? `An offline attacker guessing ~100 billion/sec would need about ${Kit.crackTime(bits)}.` : '';
      warns.replaceChildren(...notes.map((n) => h('li', {}, n)));
    }
    input.addEventListener('input', run);

    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, '🛡️ Password Strength'),
      h('p', { class: 'sub' }, 'Checked 100% on your PC. The password is never sent anywhere and is not saved.'),
      input,
      h('label', { class: 'opt', style: 'margin-top:8px' }, showBox, 'Show password'),
      meter, label, stat, warns,
      h('p', { class: 'note disclaimer' }, 'This estimates strength from length, character variety and common weak patterns. It is a guide, not a guarantee. To check whether a password has leaked in a breach, use the Breach tool — it never sends your full password.')));
    run();
    return { exposure() { return [{ title: 'Password Strength', rows: [['Sent online', 'Nothing — the password never leaves this app']] }]; } };
  },
});

// ---------------- 2FA / TOTP authenticator ----------------
registerTool({
  id: 'totp', name: '2FA Authenticator', icon: '🔢', single: true,
  desc: 'Generate the 6-digit two-factor codes (like Google Authenticator) from a secret key — all offline.',
  create(panel) {
    const entries = []; // { label, secret } — session memory only
    const listEl = h('div', { class: 'results' });
    const labelIn = h('input', { class: 'field', placeholder: 'Label (e.g. GitHub)', style: 'max-width:200px' });
    const secretIn = h('input', { class: 'field mono', placeholder: 'Secret key (base32, from the site\'s 2FA setup)', spellcheck: 'false' });
    const addBtn = h('button', { class: 'btn' }, '+ Add');

    function render() {
      listEl.replaceChildren();
      if (!entries.length) { listEl.append(h('p', { class: 'note' }, 'No codes yet. Paste a 2FA secret key above and press Add.')); return; }
      entries.forEach((e, i) => {
        const code = h('div', { class: 'otp-code mono' }, '••••••');
        const ring = h('div', { class: 'otp-ring' }); const ringFill = h('div', {}); ring.append(ringFill);
        const tick = () => {
          try {
            const c = Kit.totp(e.secret);
            code.textContent = c.slice(0, 3) + ' ' + c.slice(3);
            code.classList.remove('err');
          } catch { code.textContent = 'bad key'; code.classList.add('err'); }
          const left = 30 - Math.floor(Date.now() / 1000) % 30;
          ringFill.style.width = (left / 30 * 100) + '%';
          ring.title = left + 's left';
        };
        tick(); e._tick = tick;
        listEl.append(h('div', { class: 'otp-row' },
          h('div', { class: 'otp-meta' }, h('b', {}, e.label || 'Account'), ring),
          code,
          Cyber.copyBtn(() => Kit.totp(e.secret), '⧉'),
          h('button', { class: 'btn ghost', onclick: () => { entries.splice(i, 1); render(); } }, 'Remove')));
      });
    }
    const add = () => {
      const s = secretIn.value.trim();
      if (!s) return;
      try { Kit.totp(s); } catch { return; }
      entries.push({ label: labelIn.value.trim(), secret: s });
      labelIn.value = ''; secretIn.value = ''; render();
    };
    addBtn.addEventListener('click', add);
    secretIn.addEventListener('keydown', (e) => { if (e.key === 'Enter') add(); });
    const timer = setInterval(() => entries.forEach((e) => e._tick && e._tick()), 1000);

    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, '🔢 2FA Authenticator'),
      h('p', { class: 'sub' }, 'Shows the same 6-digit codes as Google Authenticator / Authy, computed on your PC.'),
      h('div', { class: 'row' }, labelIn, secretIn, addBtn),
      listEl,
      h('p', { class: 'note disclaimer' }, 'When a site offers "scan QR or enter a code", use the "can\'t scan / manual entry" option to get the base32 secret and paste it here. Codes are computed locally and are never sent. Secrets live only in memory for this session — to keep them, store them in the Vault. Codes refresh every 30 seconds (RFC 6238, SHA-1).')));
    render();
    return { destroy() { clearInterval(timer); }, exposure() { return [{ title: '2FA Authenticator', rows: [['Codes in memory', String(entries.length)], ['Sent online', 'Nothing — fully local']] }]; } };
  },
});

// ---------------- UUID & token generator ----------------
registerTool({
  id: 'uuid', name: 'UUID & Tokens', icon: '🎲', single: true,
  desc: 'Generate unique IDs (UUID v4) and random secure tokens / API keys / PINs.',
  create(panel) {
    function uuidv4() {
      const b = Kit.randBytes(16);
      b[6] = (b[6] & 0x0f) | 0x40; b[8] = (b[8] & 0x3f) | 0x80;
      const hx = Kit.hex(b);
      return `${hx.slice(0, 8)}-${hx.slice(8, 12)}-${hx.slice(12, 16)}-${hx.slice(16, 20)}-${hx.slice(20)}`;
    }
    const b64url = (n) => { const s = btoa(String.fromCharCode(...Kit.randBytes(n))); return s.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
    const TYPES = {
      'UUID v4': () => uuidv4(),
      'Hex token (32 chars)': () => Kit.hex(Kit.randBytes(16)),
      'Hex token (64 chars)': () => Kit.hex(Kit.randBytes(32)),
      'API key (43 chars, URL-safe)': () => b64url(32),
      'Numeric PIN (6 digits)': () => String(Kit.randInt(1000000)).padStart(6, '0'),
    };
    const sel = h('select', { class: 'field' }, Object.keys(TYPES).map((k) => h('option', { value: k }, k)));
    const countSel = h('select', { class: 'field' }, [1, 3, 5, 10, 25].map((n) => h('option', { value: n }, n + '×')));
    const out = h('textarea', { class: 'field mono', rows: 8, readonly: true });
    const gen = () => { const n = +countSel.value, f = TYPES[sel.value]; out.value = Array.from({ length: n }, f).join('\n'); };
    sel.addEventListener('change', gen); countSel.addEventListener('change', gen);

    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, '🎲 UUID & Token Generator'),
      h('p', { class: 'sub' }, 'Unique identifiers and unguessable random tokens, generated locally.'),
      h('div', { class: 'row' }, sel, countSel, h('button', { class: 'btn', onclick: gen }, '↻ Generate'), Cyber.copyBtn(() => out.value, '⧉ Copy all')),
      out,
      h('p', { class: 'note disclaimer' }, 'All values use crypto.getRandomValues. UUID v4 and tokens are unique and unpredictable. Nothing is sent or stored.')));
    gen();
    return { exposure() { return [{ title: 'UUID & Tokens', rows: [['Sent online', 'Nothing — fully local']] }]; } };
  },
});
