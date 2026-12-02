'use strict';
// Tools 2 & 3: Ping and Traceroute.
Cyber.reconTool({
  id: 'ping',
  name: 'Ping',
  icon: '📡',
  desc: 'Check if a host is alive and measure round-trip time and packet loss.',
  placeholder: 'example.com or 8.8.8.8',
  authNote: 'I am allowed to probe this host.',
  extra(box) {
    const count = h('select', { class: 'field' }, [4, 8, 12, 20].map((n) => h('option', { value: n }, `${n} pings`)));
    box.append(count);
    return () => ({ count: +count.value });
  },
  async run(host, opts, { out }) {
    const r = await window.nyx.net.ping(host, opts.count);
    out('Result', Cyber.kv([
      ['Host', r.host], ['Alive', r.alive ? '✔ yes' : '✖ no reply'], ['Sent', r.sent], ['Received', r.received],
      ['Packet loss', r.lossPct != null ? r.lossPct + '%' : '–'],
      ['Min / Avg / Max', r.avgMs != null ? `${r.minMs} / ${r.avgMs} / ${r.maxMs} ms` : '–']]));
    out('Raw output', Cyber.mono(r.raw));
    return r;
  },
  summary(r) { return [{ title: 'Ping: ' + r.host, rows: [['Alive', r.alive ? 'yes' : 'no'], ['Avg RTT', r.avgMs != null ? r.avgMs + ' ms' : '–'], ['Loss', (r.lossPct ?? '–') + '%']] }]; },
});

Cyber.reconTool({
  id: 'trace',
  name: 'Traceroute',
  icon: '🧭',
  desc: 'Map the network path to a host, hop by hop, with latency at each router.',
  placeholder: 'example.com',
  authNote: 'I am allowed to probe the path to this host.',
  async run(host, _opts, { out }) {
    const tbody = h('tbody');
    const table = h('table', {}, h('thead', {}, h('tr', {}, ['Hop', 'Router IP', 'RTT (3 probes)'].map((t) => h('th', {}, t)))), tbody);
    out('Path', table);
    const off = window.nyx.net.onProgress((p) => {
      if (p.job !== 'traceroute' || !p.hop) return;
      const hop = p.hop;
      tbody.append(h('tr', { class: 'srv' },
        h('td', {}, hop.hop),
        h('td', {}, hop.ip === '*' ? Cyber.badge('timeout', 'warn') : (hop.ip || '…')),
        h('td', {}, hop.times.map((t) => (t == null ? '*' : t + ' ms')).join('  ') || '–')));
    });
    try {
      const r = await window.nyx.net.traceroute(host);
      // rebuild the table from the final result (drops the trailing silent hops we stopped at)
      tbody.replaceChildren(...r.hops.map((hop) => h('tr', { class: 'srv' },
        h('td', {}, hop.hop),
        h('td', {}, hop.ip === '*' ? Cyber.badge('no reply', 'warn') : hop.ip),
        h('td', {}, hop.times.map((t) => (t == null ? '*' : t + ' ms')).join('  ') || '–'))));
      out('Summary', h('p', { class: 'note' },
        r.reached ? `Reached ${r.host} in ${r.hops.length} hops.`
          : r.stoppedEarly ? `Stopped after ${r.hops.length} hops: the next routers (or the target itself) don't answer traceroute. That's normal for many servers and firewalls — the host can still be reachable (try Ping).`
            : `Finished after ${r.hops.length} hops.`));
      return r;
    } finally { off(); }
  },
  summary(r) { return [{ title: 'Traceroute: ' + r.host, rows: [['Hops', r.hops.length], ['Final hop', r.hops.length ? (r.hops[r.hops.length - 1].ip || '?') : '?']] }]; },
});
