'use strict';
registerTool({
  id: 'speed',
  name: 'Speed Test',
  icon: '⚡',
  desc: 'Download, upload, ping and jitter, measured through your current VPN / proxy / Tor route.',
  single: true,
  create(panel, api) {
    const gauge = h('div', { class: 'gauge' }, '—', h('small', {}, 'Mbps'));
    const phase = h('p', { class: 'sub' }, 'Press Start. The test runs through the same route as the Private Browser.');
    const stat = (label) => { const b = h('b', {}, '—'); return [h('div', { class: 'stat' }, h('span', {}, label), b), b]; };
    const [pingBox, pingV] = stat('Ping');
    const [jitBox, jitV] = stat('Jitter');
    const [downBox, downV] = stat('Download');
    const [upBox, upV] = stat('Upload');
    const history = h('ul', { class: 'dlist' });
    const startBtn = h('button', { class: 'btn', onclick: start }, '▶ Start test');
    const past = [];
    let routeLabel = '';

    function setGauge(v) { gauge.firstChild.textContent = v == null ? '—' : v.toFixed(v < 10 ? 1 : 0); }

    async function start() {
      startBtn.disabled = true;
      [pingV, jitV, downV, upV].forEach((b) => (b.textContent = '…'));
      try {
        const st = await window.nyx.vpn.status();
        routeLabel = st.tunnelUp ? 'VPN' : st.route.label;
        const r = await window.nyx.speed.run();
        past.unshift(`${new Date(r.at).toLocaleTimeString()} — ↓ ${r.downMbps} Mbps · ↑ ${r.upMbps} Mbps · ${r.pingMs} ms (${routeLabel})`);
        history.replaceChildren(...past.slice(0, 10).map((x) => h('li', {}, x)));
      } catch (e) {
        phase.textContent = 'Test failed: ' + String(e.message).replace(/^Error invoking remote method '[^']+': (Error: )?/, '');
      }
      startBtn.disabled = false;
    }

    const off = window.nyx.speed.onProgress((p) => {
      if (p.phase === 'ping') phase.textContent = 'Measuring ping…';
      if (p.phase === 'ping-done') { pingV.textContent = `${p.pingMs} ms`; jitV.textContent = `${p.jitterMs} ms`; phase.textContent = 'Measuring download…'; }
      if (p.phase === 'download') setGauge(p.mbps);
      if (p.phase === 'download-done') { downV.textContent = `${p.mbps.toFixed(1)} Mbps`; phase.textContent = 'Measuring upload…'; }
      if (p.phase === 'upload') setGauge(p.mbps);
      if (p.phase === 'done') { upV.textContent = `${p.upMbps} Mbps`; setGauge(p.downMbps); phase.textContent = `Done via ${routeLabel}. Server: Cloudflare (nearest location).`; }
    });

    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, 'Speed Test'),
      phase,
      h('div', { class: 'box', style: 'text-align:center;padding:36px' }, gauge, h('div', { class: 'row', style: 'justify-content:center' }, startBtn)),
      h('div', { class: 'stats' }, pingBox, jitBox, downBox, upBox),
      h('h2', {}, 'This session'), history,
      h('p', { class: 'note' }, 'Results are not saved or uploaded anywhere. Compare speeds of different VPN servers/proxies by running the test after switching.')));
    return {
      destroy() { off(); },
      async exposure() {
        return [{ title: 'Speed Test', rows: [['Test server', 'speed.cloudflare.com'], ['Cloudflare sees', 'the IP of your current route (VPN/proxy/Tor or your real IP)'], ['Saved', 'Nothing']] }];
      },
    };
  },
});
