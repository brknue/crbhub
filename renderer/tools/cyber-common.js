'use strict';
// Shared building blocks for the CrbHub cyber toolkit (port scanner, DNS, WHOIS, TLS, etc.).
const Cyber = (() => {
  const clean = (e) => String((e && e.message) || e).replace(/^Error invoking remote method '[^']+': (Error: )?/, '');

  function kv(rows) {
    const t = h('div', { class: 'kv' });
    for (const [k, v] of rows) {
      if (v === undefined || v === null || v === '') continue;
      t.append(h('div', { class: 'k' }, k), h('div', { class: 'v' }, String(v)));
    }
    return t;
  }

  function copyBtn(getText, label = 'Copy') {
    return h('button', { class: 'btn ghost', onclick: () => window.nyx.copy(getText(), 30).then(() => Cyber.toast && Cyber.toast('Copied')) }, label);
  }

  function out(node, title, bodyNode) {
    node.append(h('div', { class: 'cyber-card' }, title ? h('div', { class: 'dtitle' }, title) : null, bodyNode));
  }

  function mono(text) { return h('pre', { class: 'mono-block' }, String(text)); }

  function badge(text, kind) { return h('span', { class: 'cbadge ' + (kind || '') }, text); }

  // Authorisation gate shared by every active-recon tool.
  function authRow(noteText) {
    const box = h('input', { type: 'checkbox' });
    const row = h('label', { class: 'authrow' }, box,
      h('span', {}, noteText || 'I am authorised to test this target (I own it or have written permission).'));
    return { el: row, ok: () => box.checked, box };
  }

  // Standard recon tool scaffold: a target field, optional extra controls, auth gate, run button,
  // a results area, and a built-in "My data" exposure summary of the last result.
  function reconTool({ id, name, icon, desc, single = true, placeholder = 'example.com', authNote, extra, run, summary }) {
    registerTool({
      id, name, icon, desc, single,
      create(panel, api) {
        Cyber.toast = api.toast;
        let last = null;
        const target = h('input', { class: 'field', placeholder, spellcheck: 'false' });
        const extraBox = h('div', { class: 'row' });
        const collectExtra = extra ? extra(extraBox) : () => ({});
        const auth = authRow(authNote);
        const runBtn = h('button', { class: 'btn' }, '▶ Run');
        const status = h('span', { class: 'note' });
        const results = h('div', { class: 'results' });

        const doRun = async () => {
          if (!target.value.trim()) return api.toast('Enter a target first.');
          if (!auth.ok()) return api.toast('Tick the authorisation box first.');
          runBtn.disabled = true;
          status.textContent = 'Running…';
          results.replaceChildren();
          try {
            last = await run(target.value.trim(), collectExtra(), { results, status, out: (t, b) => out(results, t, b), api });
            status.textContent = 'Done.';
            api.refreshDrawer();
          } catch (e) {
            status.textContent = '';
            out(results, 'Error', h('p', { class: 'note' }, clean(e)));
          }
          runBtn.disabled = false;
        };
        runBtn.addEventListener('click', doRun);
        target.addEventListener('keydown', (e) => { if (e.key === 'Enter' && auth.ok()) doRun(); });

        panel.append(h('div', { class: 'scroll' },
          h('h1', {}, name),
          h('p', { class: 'sub' }, desc),
          h('div', { class: 'tool-controls' },
            h('div', { class: 'row' }, target, extraBox.childNodes.length ? extraBox : null),
            auth.el,
            h('div', { class: 'row' }, runBtn, status)),
          results,
          h('p', { class: 'note disclaimer' }, '⚠ Only run these tools against systems you own or are explicitly allowed to test. Unauthorised scanning can be illegal. CrbHub only reads information a target chooses to reveal — it never exploits or attacks.')));

        return {
          async exposure() {
            if (!last) return [{ title: name, note: 'Run the tool to see results here.' }];
            return summary ? summary(last) : [{ title: name, rows: Object.entries(last).map(([k, v]) => [k, typeof v === 'object' ? JSON.stringify(v).slice(0, 120) : v]) }];
          },
        };
      },
    });
  }

  return { clean, kv, copyBtn, out, mono, badge, authRow, reconTool };
})();
