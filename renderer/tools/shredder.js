'use strict';
registerTool({
  id: 'shredder',
  name: 'File Shredder',
  icon: '🗑',
  desc: 'Destroy files and folders beyond recovery: multi-pass overwrite, name scrambling, then delete.',
  single: true,
  create(panel, api) {
    let picked = null;
    const list = h('ul', { class: 'dlist' });
    const passes = h('select', { class: 'field' },
      h('option', { value: '1' }, '1 pass — fast (fine for SSDs)'),
      h('option', { value: '3', selected: true }, '3 passes — random / zero / random (recommended)'),
      h('option', { value: '7' }, '7 passes — paranoid'));
    passes.value = '3';
    const bar = h('div', { class: 'progressbar' }, h('div'));
    const status = h('p', { class: 'note' }, 'Nothing selected.');
    const goBtn = h('button', { class: 'btn', disabled: true, onclick: run }, '🔥 Shred permanently');
    const results = h('div');

    async function pick(kind) {
      try {
        const r = await window.nyx.shred.pick(kind);
        if (!r) return;
        picked = r;
        list.replaceChildren(...r.paths.map((p) => h('li', {}, p)));
        status.textContent = `${r.paths.length} item(s) selected.`;
        goBtn.disabled = false;
        results.replaceChildren();
      } catch (e) { api.toast(String(e.message).replace(/^Error invoking remote method '[^']+': (Error: )?/, '')); }
    }

    async function run() {
      if (!picked) return;
      if (!confirm(`Permanently destroy ${picked.paths.length} item(s)?\n\nThey will NOT go to the Recycle Bin and cannot be recovered by anyone.`)) return;
      goBtn.disabled = true;
      const token = picked.token;
      picked = null;
      status.textContent = 'Shredding…';
      try {
        const res = await window.nyx.shred.run(token, Number(passes.value));
        const ok = res.filter((r) => r.ok).length;
        const bad = res.filter((r) => !r.ok);
        status.textContent = `Done: ${ok} destroyed${bad.length ? `, ${bad.length} failed` : ''}.`;
        results.replaceChildren(bad.length ? h('div', { class: 'warnbox' }, 'Could not shred (file in use or no permission): ', bad.map((b) => `${b.path} (${b.error})`).join('; ')) : '');
        list.replaceChildren();
        api.toast(`${ok} item(s) destroyed.`);
      } catch (e) {
        status.textContent = 'Failed: ' + e.message;
      }
    }

    const off = window.nyx.shred.onProgress(({ fraction, file }) => {
      bar.firstChild.style.width = `${Math.round(fraction * 100)}%`;
      if (file) status.textContent = `Shredding ${Math.round(fraction * 100)}% — ${file}`;
    });

    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, 'File Shredder'),
      h('p', { class: 'sub' }, 'Normal delete only removes the file\'s name; the data stays on disk and recovery tools can bring it back. Shredding overwrites the contents first.'),
      h('div', { class: 'row' },
        h('button', { class: 'btn ghost', onclick: () => pick('file') }, '📄 Choose files'),
        h('button', { class: 'btn ghost', onclick: () => pick('folder') }, '📁 Choose folders'),
        passes),
      h('div', { class: 'box', style: 'margin-top:16px' }, list, status, bar, h('div', { class: 'row' }, goBtn)),
      results,
      h('div', { class: 'warnbox' },
        'Honest note about SSDs: modern SSDs move data around internally (wear-levelling), so no software can guarantee every old copy is overwritten. ',
        'For the strongest protection on an SSD, keep BitLocker drive encryption on. Windows system folders and whole drives are blocked from shredding for your safety.')));
    return {
      destroy() { off(); },
      async exposure() {
        return [{ title: 'File Shredder', rows: [['Sent online', 'Nothing'], ['Works on', 'Only files you pick in the Windows dialog']], note: 'Shredding happens entirely on your PC.' }];
      },
    };
  },
});
