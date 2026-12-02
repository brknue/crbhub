'use strict';
// Tool 1: Port Scanner (TCP connect scan + banner grab + service names).
Cyber.reconTool({
  id: 'scan',
  name: 'Port Scanner',
  icon: '🛰',
  desc: 'Find open TCP ports on a host, with service names and banners. TCP connect scan — the same thing nmap -sT does.',
  placeholder: 'example.com or 192.168.1.1',
  extra(box) {
    const mode = h('select', { class: 'field' },
      h('option', { value: 'top' }, 'Top ~50 common ports'),
      h('option', { value: 'range' }, 'Port range'),
      h('option', { value: 'custom' }, 'Specific ports'));
    const from = h('input', { class: 'field', style: 'width:90px', placeholder: 'from', value: '1' });
    const to = h('input', { class: 'field', style: 'width:90px', placeholder: 'to', value: '1024' });
    const custom = h('input', { class: 'field', style: 'width:200px', placeholder: 'e.g. 22,80,443,8080' });
    const rangeWrap = h('span', { class: 'inline', style: 'display:none' }, from, '–', to);
    const customWrap = h('span', { class: 'inline', style: 'display:none' }, custom);
    mode.addEventListener('change', () => {
      rangeWrap.style.display = mode.value === 'range' ? '' : 'none';
      customWrap.style.display = mode.value === 'custom' ? '' : 'none';
    });
    box.append(mode, rangeWrap, customWrap);
    return () => {
      if (mode.value === 'range') return { mode: 'range', ports: [Math.max(1, +from.value || 1), Math.min(65535, +to.value || 1024)] };
      if (mode.value === 'custom') return { mode: 'custom', ports: custom.value.split(/[,\s]+/).map(Number).filter(Boolean) };
      return { mode: 'top' };
    };
  },
  async run(host, opts, { results, status, out }) {
    const off = window.nyx.net.onProgress((p) => { if (p.job === 'portscan') status.textContent = `Scanning… ${p.done}/${p.total} ports, ${p.open} open`; });
    try {
      const r = await window.nyx.net.portscan({ host, ...opts });
      out('Target', Cyber.kv([['Host', r.host], ['IP', r.ip], ['Ports scanned', r.scanned], ['Open ports', r.open.length]]));
      if (!r.open.length) out('Result', h('p', { class: 'note' }, 'No open ports found in the scanned set. The host may be down, firewalled, or those ports are closed.'));
      else {
        const table = h('table', {}, h('thead', {}, h('tr', {}, ['Port', 'State', 'Service', 'Banner'].map((t) => h('th', {}, t)))),
          h('tbody', {}, r.open.map((p) => h('tr', { class: 'srv' },
            h('td', {}, h('b', {}, p.port)),
            h('td', {}, Cyber.badge('open', 'ok')),
            h('td', {}, p.service),
            h('td', {}, p.banner ? h('span', { class: 'mono', title: p.banner }, p.banner.slice(0, 80)) : '–')))));
        out('Open ports', table);
      }
      return r;
    } finally { off(); }
  },
  summary(r) {
    return [{ title: 'Port scan: ' + r.host, rows: [['IP', r.ip], ['Open ports', r.open.map((p) => `${p.port}/${p.service}`).join(', ') || 'none'], ['Scanned', r.scanned]] }];
  },
});
