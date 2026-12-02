'use strict';
registerTool({
  id: 'notes',
  name: 'Secure Notes',
  icon: '📝',
  desc: 'Encrypted private notes with autosave, search and its own master password.',
  single: true,
  create(panel, api) {
    let data = null;
    let selId = null;
    let saveTimer = null;
    const uid = () => Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, '0')).join('');

    function locked() {
      data = null;
      NyxPw.lockScreen(panel, 'notes', 'Secure Notes', (d) => { data = d; data.notes = data.notes || []; render(); });
    }
    const offLock = window.nyx.store.onLocked((name) => { if (name === 'notes' && data) { api.toast('Notes auto-locked.'); locked(); } });

    const persist = async () => {
      try { await window.nyx.store.save('notes', data); } catch (e) { api.toast('Save failed: ' + e.message); locked(); }
    };

    function render() {
      const search = h('input', { class: 'field', placeholder: 'Search notes…' });
      const items = h('div', { class: 'items' });
      const editor = h('div', { class: 'edit-col' });
      const status = h('span', { class: 'note' });

      const drawList = () => {
        const q = search.value.toLowerCase();
        const list = data.notes.filter((n) => !q || `${n.title} ${n.body}`.toLowerCase().includes(q)).sort((a, b) => b.updated - a.updated);
        items.replaceChildren(...list.map((n) =>
          h('div', { class: 'item' + (n.id === selId ? ' sel' : ''), onclick: () => { selId = n.id; drawList(); drawEditor(); } },
            h('b', {}, n.title || 'Untitled'), h('span', {}, new Date(n.updated).toLocaleString()))));
      };

      const drawEditor = () => {
        const n = data.notes.find((x) => x.id === selId);
        if (!n) {
          editor.replaceChildren(h('h1', {}, 'Secure Notes'), h('p', { class: 'sub' }, `${data.notes.length} encrypted notes. Select one or press + New.`));
          return;
        }
        const title = h('input', { class: 'field', value: n.title, placeholder: 'Title', style: 'font-size:20px;font-weight:700' });
        const body = h('textarea', { class: 'field', value: n.body, placeholder: 'Write anything. It is encrypted on every save.', style: 'flex:1;min-height:380px' });
        const queue = () => {
          n.title = title.value; n.body = body.value; n.updated = Date.now();
          status.textContent = 'Saving…';
          clearTimeout(saveTimer);
          saveTimer = setTimeout(async () => { await persist(); status.textContent = '✔ Encrypted & saved'; drawList(); }, 600);
        };
        title.addEventListener('input', queue);
        body.addEventListener('input', queue);
        editor.replaceChildren(title, body,
          h('div', { class: 'row' }, status,
            h('button', { class: 'btn ghost', onclick: () => window.nyx.copy(body.value, 60).then(() => api.toast('Copied — clears in 60 s')) }, 'Copy'),
            h('button', { class: 'btn ghost', onclick: async () => {
              if (!confirm(`Delete "${n.title || 'Untitled'}"? This cannot be undone.`)) return;
              data.notes = data.notes.filter((x) => x.id !== n.id); selId = null; await persist(); drawList(); drawEditor();
            } }, 'Delete')));
      };

      search.addEventListener('input', drawList);
      panel.replaceChildren(h('div', { class: 'split' },
        h('div', { class: 'list-col' },
          h('div', { class: 'toolbar' }, search),
          h('div', { class: 'row', style: 'padding:0 10px 10px' },
            h('button', { class: 'btn', onclick: async () => {
              const n = { id: uid(), title: '', body: '', updated: Date.now() };
              data.notes.push(n); selId = n.id; await persist(); drawList(); drawEditor();
            } }, '+ New'),
            h('button', { class: 'btn ghost', onclick: async () => { clearTimeout(saveTimer); if (data) await persist(); await window.nyx.store.lock('notes'); locked(); } }, '🔒 Lock')),
          items),
        editor));
      drawList();
      drawEditor();
    }

    locked();
    return {
      destroy() { offLock(); },
      async exposure() {
        const i = await window.nyx.store.info('notes');
        return [{
          title: 'Secure Notes data',
          rows: [['Stored at', i.file], ['File size', `${i.size} bytes (encrypted)`], ['Encryption', i.cipher], ['Key derivation', i.kdf], ['State', i.unlocked ? 'Unlocked' : 'Locked'], ['Sent online', 'Nothing, ever']],
        }];
      },
    };
  },
});
