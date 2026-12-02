'use strict';
registerTool({
  id: 'vault',
  name: 'Password Vault',
  icon: '🔑',
  desc: 'Offline encrypted passwords (AES-256-GCM + scrypt), generator, strength meter, breach check and a health report.',
  single: true,
  create(panel, api) {
    let data = null;
    let selId = null;
    let reveal = false;
    const uid = () => Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, '0')).join('');

    function locked() {
      data = null;
      NyxPw.lockScreen(panel, 'vault', 'Password Vault', (d) => { data = d; data.entries = data.entries || []; render(); });
    }
    const offLock = window.nyx.store.onLocked((name) => { if (name === 'vault' && data) { api.toast('Vault auto-locked.'); locked(); } });

    async function save() {
      try { await window.nyx.store.save('vault', data); } catch (e) { api.toast('Save failed: ' + e.message); locked(); }
    }

    function health() {
      const counts = new Map();
      for (const e of data.entries) if (e.password) counts.set(e.password, (counts.get(e.password) || 0) + 1);
      const weak = data.entries.filter((e) => e.password && NyxPw.strength(e.password).score < 3);
      const reused = data.entries.filter((e) => counts.get(e.password) > 1);
      const old = data.entries.filter((e) => Date.now() - (e.updated || 0) > 365 * 86400000);
      return { weak, reused, old };
    }

    function render() {
      const search = h('input', { class: 'field', placeholder: 'Search…' });
      const items = h('div', { class: 'items' });
      const editor = h('div', { class: 'edit-col' });

      const drawList = () => {
        const q = search.value.toLowerCase();
        const list = data.entries.filter((e) => !q || `${e.site} ${e.username} ${e.url}`.toLowerCase().includes(q))
          .sort((a, b) => a.site.localeCompare(b.site));
        items.replaceChildren(...list.map((e) =>
          h('div', { class: 'item' + (e.id === selId ? ' sel' : ''), onclick: () => { selId = e.id; reveal = false; drawList(); drawEditor(); } },
            h('b', {}, e.site || '(no name)'), h('span', {}, e.username || ''))),
        list.length ? null : h('p', { class: 'note', style: 'padding:14px' }, 'No passwords yet. Press + New.'));
      };

      const drawEditor = () => {
        const e = data.entries.find((x) => x.id === selId);
        if (!e) return drawHealth();
        const site = h('input', { class: 'field', value: e.site, placeholder: 'e.g. Gmail' });
        const url = h('input', { class: 'field', value: e.url || '', placeholder: 'https://…' });
        const user = h('input', { class: 'field', value: e.username || '', placeholder: 'username or email' });
        const pass = h('input', { class: 'field mono', type: reveal ? 'text' : 'password', value: e.password || '' });
        const notes = h('textarea', { class: 'field', rows: 4, value: e.notes || '' });
        const meterBox = h('div', {}, NyxPw.meter(e.password || ''));
        const breach = h('span', { class: 'note' });
        const len = h('input', { type: 'range', min: 8, max: 64, value: 20 });
        const lenLbl = h('span', { class: 'note' }, '20 chars');
        const sym = h('input', { type: 'checkbox', checked: true });
        len.addEventListener('input', () => (lenLbl.textContent = `${len.value} chars`));
        pass.addEventListener('input', () => meterBox.replaceChildren(NyxPw.meter(pass.value)));

        const commit = async () => {
          Object.assign(e, { site: site.value.trim() || '(no name)', url: url.value.trim(), username: user.value, password: pass.value, notes: notes.value, updated: Date.now() });
          await save();
          drawList();
          api.toast('Saved & encrypted.');
        };

        editor.replaceChildren(
          h('h1', {}, e.site || 'New entry'),
          h('label', {}, 'Name'), site,
          h('label', {}, 'Website'), url,
          h('label', {}, 'Username'), h('div', { class: 'inline' }, user, h('button', { class: 'btn ghost', onclick: () => window.nyx.copy(user.value, 30).then(() => api.toast('Username copied')) }, 'Copy')),
          h('label', {}, 'Password'),
          h('div', { class: 'inline' }, pass,
            h('button', { class: 'btn ghost', title: 'Show/hide', onclick: () => { reveal = !reveal; pass.type = reveal ? 'text' : 'password'; } }, '👁'),
            h('button', { class: 'btn ghost', onclick: () => window.nyx.copy(pass.value, 20).then(() => api.toast('Password copied — clipboard clears in 20 s')) }, 'Copy')),
          meterBox,
          h('div', { class: 'inline' },
            h('button', { class: 'btn ghost', onclick: () => { pass.value = NyxPw.generate({ length: +len.value, symbols: sym.checked }); pass.type = 'text'; reveal = true; meterBox.replaceChildren(NyxPw.meter(pass.value)); } }, '🎲 Generate'),
            len, lenLbl, h('label', { class: 'inline note' }, sym, 'symbols')),
          h('div', { class: 'inline' },
            h('button', { class: 'btn ghost', onclick: async () => {
              breach.textContent = 'Checking…';
              try {
                const r = await window.nyx.breachCheck(pass.value);
                breach.textContent = r.count ? `⚠ Found in ${r.count.toLocaleString()} data breaches — change it!` : '✔ Not found in any known breach.';
              } catch (err) { breach.textContent = 'Breach check failed: ' + err.message; }
            } }, '🛡 Check breaches'), breach),
          h('p', { class: 'note' }, 'Breach check uses k-anonymity: only the first 5 characters of a SHA-1 hash are sent, never your password.'),
          h('label', {}, 'Notes'), notes,
          h('div', { class: 'row' },
            h('button', { class: 'btn', onclick: commit }, 'Save'),
            h('button', { class: 'btn ghost', onclick: async () => {
              if (!confirm(`Delete "${e.site}"? This cannot be undone.`)) return;
              data.entries = data.entries.filter((x) => x.id !== e.id);
              selId = null;
              await save();
              drawList(); drawEditor();
            } }, 'Delete')));
      };

      const drawHealth = () => {
        const hl = health();
        editor.replaceChildren(
          h('h1', {}, 'Vault health'),
          h('p', { class: 'sub' }, `${data.entries.length} passwords stored, encrypted on this PC only.`),
          h('div', { class: 'stats' },
            h('div', { class: 'stat' }, h('span', {}, 'Weak'), h('b', {}, hl.weak.length)),
            h('div', { class: 'stat' }, h('span', {}, 'Reused'), h('b', {}, hl.reused.length)),
            h('div', { class: 'stat' }, h('span', {}, 'Older than 1 year'), h('b', {}, hl.old.length)),
            h('div', { class: 'stat' }, h('span', {}, 'Total'), h('b', {}, data.entries.length))),
          hl.weak.length || hl.reused.length
            ? h('div', { class: 'warnbox' }, 'Fix these: ', [...new Set([...hl.weak, ...hl.reused].map((e) => e.site))].join(', '))
            : h('p', { class: 'note' }, 'No weak or reused passwords. 👍'),
          h('h2', {}, 'Quick generator'),
          (() => {
            const out = h('input', { class: 'field mono', value: NyxPw.generate({ length: 24 }) });
            return h('div', { class: 'gen' }, out, h('span', { class: 'inline' },
              h('button', { class: 'btn ghost', onclick: () => (out.value = NyxPw.generate({ length: 24 })) }, '🎲'),
              h('button', { class: 'btn ghost', onclick: () => window.nyx.copy(out.value, 20).then(() => api.toast('Copied — clears in 20 s')) }, 'Copy')));
          })());
      };

      search.addEventListener('input', drawList);
      panel.replaceChildren(h('div', { class: 'split' },
        h('div', { class: 'list-col' },
          h('div', { class: 'toolbar' }, search),
          h('div', { class: 'row', style: 'padding:0 10px 10px' },
            h('button', { class: 'btn', onclick: async () => {
              const e = { id: uid(), site: 'New entry', url: '', username: '', password: NyxPw.generate({ length: 20 }), notes: '', updated: Date.now() };
              data.entries.push(e); selId = e.id; reveal = true; await save(); drawList(); drawEditor();
            } }, '+ New'),
            h('button', { class: 'btn ghost', onclick: () => { selId = null; drawList(); drawHealth(); } }, '❤ Health'),
            h('button', { class: 'btn ghost', onclick: async () => { await window.nyx.store.lock('vault'); locked(); } }, '🔒 Lock')),
          items),
        editor));
      drawList();
      drawEditor();
    }

    locked();
    return {
      destroy() { offLock(); },
      async exposure() {
        const i = await window.nyx.store.info('vault');
        return [{
          title: 'Password Vault data',
          rows: [['Stored at', i.file], ['File size', `${i.size} bytes (encrypted)`], ['Encryption', i.cipher], ['Key derivation', i.kdf], ['State', i.unlocked ? 'Unlocked' : 'Locked'], ['Sent online', 'Nothing (breach check sends only 5 hash chars)']],
          note: 'Your vault never leaves this PC. Without the master password the file is unreadable random data.',
        }];
      },
    };
  },
});
