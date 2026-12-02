'use strict';
// Shared helpers for encrypted tools: password strength, generator, and the lock screen.
const NyxPw = (() => {
  const COMMON = ['password', '123456', 'qwerty', 'letmein', 'welcome', 'admin', 'iloveyou', 'monkey', 'dragon', 'football',
    'baseball', 'abc123', 'master', 'shadow', 'sunshine', 'princess', 'login', 'passw0rd', 'starwars', 'hello', 'freedom', 'whatever'];

  function strength(pw) {
    if (!pw) return { score: 0, label: 'Empty', bits: 0, crack: '' };
    let pool = 0;
    if (/[a-z]/.test(pw)) pool += 26;
    if (/[A-Z]/.test(pw)) pool += 26;
    if (/\d/.test(pw)) pool += 10;
    if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
    let bits = pw.length * Math.log2(Math.max(pool, 2));
    const lower = pw.toLowerCase();
    if (COMMON.some((w) => lower.includes(w))) bits *= 0.4;
    if (/(.)\1{2,}/.test(pw)) bits *= 0.8;
    if (/(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef|qwer|asdf|zxcv)/i.test(pw)) bits *= 0.75;
    if (/^[A-Za-z]+\d{1,4}[!.?]?$/.test(pw)) bits *= 0.7;
    const secs = Math.pow(2, bits) / 1e11; // offline attacker, ~100 billion guesses/sec
    const crack = secs < 1 ? 'instantly' : secs < 3600 ? `${Math.ceil(secs / 60)} minutes` : secs < 86400 * 365 ? `${Math.ceil(secs / 86400)} days`
      : secs < 86400 * 365 * 1e6 ? `${Math.round(secs / (86400 * 365)).toLocaleString()} years` : 'millions of years+';
    const score = bits < 35 ? 1 : bits < 55 ? 2 : bits < 75 ? 3 : 4;
    return { score, label: ['Empty', 'Weak', 'Fair', 'Strong', 'Very strong'][score], bits: Math.round(bits), crack };
  }

  function randInt(n) {
    const buf = new Uint32Array(1);
    const limit = Math.floor(0x100000000 / n) * n;
    do { crypto.getRandomValues(buf); } while (buf[0] >= limit); // no modulo bias
    return buf[0] % n;
  }

  function generate({ length = 20, upper = true, digits = true, symbols = true } = {}) {
    const sets = ['abcdefghijkmnopqrstuvwxyz'];
    if (upper) sets.push('ABCDEFGHJKLMNPQRSTUVWXYZ');
    if (digits) sets.push('23456789');
    if (symbols) sets.push('!@#$%^&*-_=+?.:;~');
    const all = sets.join('');
    const out = sets.map((s) => s[randInt(s.length)]); // at least one of each
    while (out.length < length) out.push(all[randInt(all.length)]);
    for (let i = out.length - 1; i > 0; i--) { const j = randInt(i + 1); [out[i], out[j]] = [out[j], out[i]]; }
    return out.join('');
  }

  function meter(pw) {
    const s = strength(pw);
    const colors = ['#555', '#ff2d5f', '#ffc24b', '#7bd88f', '#2be38f'];
    return h('div', {},
      h('div', { class: 'meter' }, h('div', { style: `width:${s.score * 25}%;background:${colors[s.score]}` })),
      h('span', { class: 'note' }, pw ? `${s.label} · ~${s.bits} bits · cracked ${s.crack}` : ''));
  }

  // Lock screen for a SecureStore. onOpen(data) is called after create/unlock.
  function lockScreen(container, storeName, title, onOpen) {
    (async () => {
      const info = await window.nyx.store.info(storeName);
      const pw = h('input', { class: 'field', type: 'password', placeholder: 'Master password', autocomplete: 'off' });
      const pw2 = h('input', { class: 'field', type: 'password', placeholder: 'Repeat master password', autocomplete: 'off' });
      const meterBox = h('div');
      const err = h('p', { class: 'note' });
      const go = h('button', { class: 'btn' }, info.exists ? 'Unlock' : 'Create encrypted ' + title);
      const submit = async () => {
        err.textContent = '';
        go.disabled = true;
        go.textContent = info.exists ? 'Unlocking…' : 'Encrypting…';
        try {
          if (!info.exists) {
            if (pw.value !== pw2.value) throw new Error('Passwords do not match');
            if (strength(pw.value).score < 2) throw new Error('Choose a stronger master password (it protects everything)');
          }
          const data = info.exists ? await window.nyx.store.unlock(storeName, pw.value) : await window.nyx.store.create(storeName, pw.value);
          pw.value = ''; pw2.value = '';
          onOpen(data);
        } catch (e) {
          err.textContent = String(e.message || e).replace(/^Error invoking remote method '[^']+': (Error: )?/, '');
          go.disabled = false;
          go.textContent = info.exists ? 'Unlock' : 'Create encrypted ' + title;
        }
      };
      go.addEventListener('click', submit);
      [pw, pw2].forEach((i) => i.addEventListener('keydown', (e) => e.key === 'Enter' && submit()));
      pw.addEventListener('input', () => { if (!info.exists) meterBox.replaceChildren(meter(pw.value)); });
      container.replaceChildren(h('div', { class: 'scroll' },
        h('div', { class: 'lockscreen' },
          h('div', { class: 'big' }, '🔒'),
          h('h1', {}, title),
          h('p', { class: 'sub' }, info.exists
            ? 'Locked. Enter your master password.'
            : 'Choose a master password. It is never stored anywhere: if you forget it, nobody (not even NyxHub) can recover your data.'),
          pw, info.exists ? null : pw2, meterBox, go, err,
          h('p', { class: 'note' }, `${info.cipher} · key from ${info.kdf} · auto-locks after ${info.autoLockMin} min idle`))));
      setTimeout(() => pw.focus(), 50);
    })();
  }

  return { strength, generate, meter, lockScreen };
})();
