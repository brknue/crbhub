'use strict';
registerTool({
  id: 'vpn',
  name: 'VPN & Proxy',
  icon: '⛨',
  desc: 'Free VPN servers worldwide, tested proxies in dozens of countries, Tor, auto location changing and a kill switch.',
  single: true,
  create(panel, api) {
    let servers = [];
    let proxies = [];
    let selected = null;
    let st = null;
    let view = 'vpn';
    const cleanErr = (e) => String((e && e.message) || e).replace(/^Error invoking remote method '[^']+': (Error: )?/, '');

    // ---------- status box ----------
    const orb = h('div', { class: 'orb' }, '⛨');
    const stateTitle = h('h1', {}, 'Not protected');
    const stateSub = h('p', { class: 'sub' }, '');
    const ipLine = h('p', { class: 'note' }, '');
    const connectBtn = h('button', { class: 'btn', onclick: onConnect }, 'Connect');
    const disconnectBtn = h('button', { class: 'btn ghost', onclick: onDisconnectAll }, 'Disconnect all');
    const ipBtn = h('button', { class: 'btn ghost', onclick: checkIp }, 'Check my IP');
    const openvpnWarn = h('div', { class: 'warnbox' });

    // ---------- advanced box ----------
    const killToggle = h('input', { type: 'checkbox', onchange: async (e) => { await window.nyx.settings.set('killSwitch', e.target.checked); api.toast(e.target.checked ? 'Kill switch ON: the browser is blocked whenever you are not protected.' : 'Kill switch off.'); } });
    const rotMin = h('select', { class: 'field', onchange: applyRotation },
      [['0', 'Off'], ['1', 'Every 1 min'], ['5', 'Every 5 min'], ['10', 'Every 10 min'], ['30', 'Every 30 min'], ['60', 'Every hour']].map(([v, t]) => h('option', { value: v }, t)));
    const rotTarget = h('select', { class: 'field', onchange: applyRotation }, h('option', { value: 'vpn' }, 'VPN servers'), h('option', { value: 'proxy' }, 'Proxies (browser)'));
    const rotCountry = h('select', { class: 'field', onchange: applyRotation }, h('option', { value: '' }, 'Any country'));
    const rotNote = h('p', { class: 'note' });

    // ---------- VPN list ----------
    const filter = h('input', { class: 'filter', placeholder: 'Search country or server…', oninput: renderVpn });
    const sortSel = h('select', { class: 'filter', onchange: renderVpn },
      h('option', { value: 'score' }, 'Sort: best overall'), h('option', { value: 'speed' }, 'Sort: fastest'),
      h('option', { value: 'ping' }, 'Sort: lowest ping'), h('option', { value: 'country' }, 'Sort: country A–Z'));
    const vpnBody = h('tbody');
    const vpnMsg = h('p', { class: 'note' }, 'Loading free servers…');
    const countrySummary = h('p', { class: 'note' });

    // ---------- proxies ----------
    let proxyType = 'socks5';
    const typeSeg = h('div', { class: 'seg' },
      h('button', { class: 'on', onclick: (e) => setType('socks5', e) }, 'SOCKS5 (recommended)'),
      h('button', { onclick: (e) => setType('http', e) }, 'HTTP'));
    const findBtn = h('button', { class: 'btn', onclick: findProxies }, '🔎 Find working proxies');
    const proxyBar = h('div', { class: 'progressbar' }, h('div'));
    const proxyMsg = h('p', { class: 'note' }, 'Press "Find working proxies". NyxHub downloads public proxy lists and really tests each one (speed + country) in an isolated sandbox.');
    const proxyFilter = h('input', { class: 'filter', placeholder: 'Filter by country…', oninput: renderProxies });
    const customInput = h('input', { class: 'filter', placeholder: 'Your own proxy: socks5://host:port' });
    const proxyBody = h('tbody');

    // ---------- Tor ----------
    const torToggle = h('input', { type: 'checkbox', onchange: onTor });
    const torNote = h('p', { class: 'note' });

    const seg = h('div', { class: 'seg' },
      ['vpn', 'proxy', 'tor'].map((v) => h('button', { 'data-v': v, class: v === view ? 'on' : '', onclick: () => setView(v) },
        { vpn: '⛨ VPN servers', proxy: '🌐 Proxies', tor: '🧅 Tor' }[v])));

    const vpnView = h('div', {},
      h('div', { class: 'row' }, filter, sortSel,
        h('button', { class: 'btn ghost', onclick: () => load(true) }, '⟳ Refresh'),
        h('button', { class: 'btn ghost', onclick: importCfg }, '📂 Import .ovpn')),
      vpnMsg, countrySummary,
      h('table', {},
        h('thead', {}, h('tr', {}, ['Country', 'Server', 'Speed', 'Ping', 'Users', 'Uptime', 'Logs', 'Source'].map((t) => h('th', {}, t)))),
        vpnBody),
      h('div', { class: 'warnbox' },
        'Honest note: VPN Gate servers are run by volunteers. They hide your IP from websites and your ISP, but a server operator can see which sites you connect to and VPN Gate keeps connection logs. ',
        'Content inside HTTPS stays encrypted. For a trusted free VPN, get a free Proton VPN account and use "Import .ovpn". ',
        h('button', { class: 'btn ghost', onclick: () => window.nyx.openExternal('https://protonvpn.com/free-vpn') }, 'Proton VPN free')),
      h('p', { class: 'note' }, 'If OpenVPN asks for a username/password on a VPN Gate server, use vpn / vpn.'));

    const proxyView = h('div', { style: 'display:none' },
      h('div', { class: 'row' }, typeSeg, findBtn, proxyFilter),
      h('div', { style: 'margin-top:10px' }, proxyBar), proxyMsg,
      h('div', { class: 'row' }, customInput, h('button', { class: 'btn ghost', onclick: useCustom }, 'Use my proxy'),
        h('button', { class: 'btn ghost', onclick: () => useProxy(null) }, 'Stop using proxy')),
      h('table', {},
        h('thead', {}, h('tr', {}, ['Country', 'City', 'Exit IP', 'Provider', 'Type', 'Latency', ''].map((t) => h('th', {}, t)))),
        proxyBody),
      h('div', { class: 'warnbox' },
        'Proxies change the browser\'s location instantly, with no install. Public proxies are run by strangers: HTTPS-only mode keeps your page content encrypted, but the proxy can see which sites you visit. Never log in to important accounts through a public proxy.'));

    const torView = h('div', { style: 'display:none' },
      h('div', { class: 'box' },
        h('b', {}, '🧅 Tor mode (browser only)'),
        h('p', { class: 'note' }, 'Sends the Private Browser through the Tor network: 3 encrypted hops, and no single relay knows both who you are and what you visit. Slower, but the strongest free anonymity there is.'),
        h('label', { class: 'toggle' }, 'Route browser through Tor', torToggle),
        torNote,
        h('button', { class: 'btn ghost', onclick: () => window.nyx.openExternal('https://www.torproject.org/download/') }, 'Get Tor Browser')));

    panel.append(
      h('div', { class: 'scroll' },
        h('div', { class: 'vpn-top' },
          h('div', { class: 'box' },
            h('div', { class: 'status-big' }, orb, h('div', {}, stateTitle, stateSub)),
            h('div', { class: 'row' }, connectBtn, disconnectBtn, ipBtn),
            ipLine, openvpnWarn),
          h('div', { class: 'box' },
            h('b', {}, '⚙ Advanced'),
            h('label', { class: 'toggle' }, h('span', {}, 'Kill switch', h('br'), h('span', { class: 'note' }, 'Block the browser whenever VPN/proxy/Tor is off')), killToggle),
            h('div', { class: 'toggle' }, h('span', {}, 'Change location automatically'), rotMin),
            h('div', { class: 'row' }, rotTarget, rotCountry,
              h('button', { class: 'btn ghost', onclick: async () => { await window.nyx.vpn.rotateNow(); api.toast('Switching location…'); refreshStatus(); } }, '🔀 New location now')),
            rotNote)),
        h('div', { class: 'row', style: 'margin-top:22px' }, seg),
        vpnView, proxyView, torView));

    function setView(v) {
      view = v;
      seg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.v === v));
      vpnView.style.display = v === 'vpn' ? '' : 'none';
      proxyView.style.display = v === 'proxy' ? '' : 'none';
      torView.style.display = v === 'tor' ? '' : 'none';
    }
    function setType(t, e) {
      proxyType = t;
      typeSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b === e.target));
    }

    // ---------- rendering ----------
    function renderVpn() {
      const q = filter.value.trim().toLowerCase();
      let list = servers.filter((s) => !q || s.country.toLowerCase().includes(q) || s.cc.toLowerCase() === q || s.host.toLowerCase().includes(q));
      const by = sortSel.value;
      if (by === 'speed') list = [...list].sort((a, b) => b.speedMbps - a.speedMbps);
      if (by === 'ping') list = [...list].sort((a, b) => (a.ping || 9999) - (b.ping || 9999));
      if (by === 'country') list = [...list].sort((a, b) => a.country.localeCompare(b.country));
      vpnBody.replaceChildren(...list.map((s) =>
        h('tr', { class: 'srv' + (selected === s.id ? ' sel' : ''), onclick: () => { selected = s.id; renderVpn(); renderState(); }, ondblclick: () => { selected = s.id; onConnect(); } },
          h('td', {}, h('span', { class: 'cc' }, s.cc), ' ', s.country),
          h('td', {}, s.host, st && st.connectedId === s.id ? h('span', { class: 'cbadge ok' }, st.tunnelUp ? 'connected' : 'connecting') : null),
          h('td', {}, s.speedMbps ? [h('span', { class: 'bar', style: `width:${Math.min(80, 4 + s.speedMbps / 4)}px` }), ` ${s.speedMbps} Mbps`] : '–'),
          h('td', {}, s.ping ? `${s.ping} ms` : '–'),
          h('td', {}, s.sessions || '–'),
          h('td', {}, s.uptimeDays ? `${s.uptimeDays} d` : '–'),
          h('td', {}, s.logPolicy),
          h('td', {}, s.source))));
      const countries = new Map();
      for (const s of servers) if (s.cc !== '★') countries.set(s.cc, s.country);
      countrySummary.textContent = `${countries.size} countries: ${[...countries.values()].sort().join(', ')}`;
      fillCountries();
    }

    function renderProxies() {
      const q = proxyFilter.value.trim().toLowerCase();
      const cur = st && st.route.mode === 'proxy' ? st.route.proxy : null;
      const list = proxies.filter((p) => !q || p.country.toLowerCase().includes(q) || p.cc.toLowerCase() === q);
      proxyBody.replaceChildren(...list.map((p) =>
        h('tr', { class: 'srv' + (cur === p.proxy ? ' sel' : '') },
          h('td', {}, h('span', { class: 'cc' }, p.cc), ' ', p.country),
          h('td', {}, p.city || '–'),
          h('td', {}, p.ip),
          h('td', {}, p.isp || '–'),
          h('td', {}, p.type.toUpperCase()),
          h('td', {}, `${p.latencyMs} ms`),
          h('td', {}, cur === p.proxy ? '✔ in use' : h('button', { class: 'btn ghost', onclick: () => useProxy(p.proxy) }, 'Use')))));
      fillCountries();
    }

    function fillCountries() {
      const pool = rotTarget.value === 'proxy' ? proxies : servers.filter((s) => s.cc !== '★');
      const map = new Map(pool.map((s) => [s.cc, s.country]));
      const keep = rotCountry.value;
      rotCountry.replaceChildren(h('option', { value: '' }, 'Any country'),
        ...[...map.entries()].sort((a, b) => a[1].localeCompare(b[1])).map(([cc, name]) => h('option', { value: cc }, `${name} (${cc})`)));
      rotCountry.value = map.has(keep) ? keep : '';
    }

    function renderState() {
      if (!st) return;
      const sel = servers.find((s) => s.id === selected);
      const masked = st.route.mode !== 'direct';
      const vs = st.vpnState;
      orb.className = 'orb' + (st.tunnelUp || masked ? ' on' : vs === 'connecting' || vs === 'error' ? ' busy' : '');
      const parts = [];
      if (vs === 'connected') parts.push(`Whole PC protected by VPN · ${st.connectedName}${st.vpnCipher ? ` · ${st.vpnCipher}` : ''}`);
      else if (vs === 'connecting') parts.push(`Connecting to ${st.connectedName || 'VPN'}…`);
      else if (vs === 'error') parts.push(`${st.connectedName}: ${st.vpnError || 'problem connecting'}`);
      if (masked) parts.push(`Browser via ${st.route.label}`);
      stateTitle.textContent = st.tunnelUp || masked ? 'Protected' : vs === 'connecting' ? 'Connecting…' : vs === 'error' ? 'Connection problem' : 'Not protected';
      stateSub.textContent = parts.join(' · ') || (sel ? `Selected: ${sel.country} · ${sel.host}` : 'Pick a VPN server, a proxy, or Tor below.');
      connectBtn.textContent = st.connectedId ? 'Switch to selected' : 'Connect';
      connectBtn.disabled = !selected || !st.openvpnInstalled || selected === st.connectedId;
      disconnectBtn.disabled = !st.connectedId && !masked;
      torToggle.checked = st.torOn;
      torNote.textContent = st.torAvailable ? 'Tor detected and ready.' : 'Tor is not running. Install and open Tor Browser (it runs Tor on port 9150), then switch this on.';
      openvpnWarn.style.display = st.openvpnInstalled ? 'none' : 'block';
      openvpnWarn.replaceChildren('VPN servers protect your whole PC but need the free official OpenVPN client (one-time install). Proxies and Tor work without it. ',
        h('button', { class: 'btn ghost', onclick: () => window.nyx.openExternal('https://openvpn.net/community-downloads/') }, 'Get OpenVPN'));
      const r = st.rotation;
      rotNote.textContent = r.minutes ? `Next location change around ${new Date(r.nextAt).toLocaleTimeString()} (${r.target === 'proxy' ? 'proxies' : 'VPN servers'}${r.country ? `, ${r.country}` : ''}).` : 'Location rotation is off.';
      renderProxies();
    }

    async function refreshStatus() {
      const prevKey = st ? `${st.connectedId}|${st.tunnelUp}` : '';
      try { st = await window.nyx.vpn.status(); } catch { return; }
      if (`${st.connectedId}|${st.tunnelUp}` !== prevKey && servers.length) renderVpn();
      const s = await window.nyx.settings.get();
      killToggle.checked = s.killSwitch;
      if (document.activeElement !== rotMin) rotMin.value = String(st.rotation.minutes);
      renderState();
    }

    async function load(force) {
      vpnMsg.textContent = 'Loading free servers…';
      try {
        servers = await window.nyx.vpn.list(force);
        vpnMsg.textContent = `${servers.length} servers. Click to select, double-click to connect.`;
      } catch (e) {
        vpnMsg.textContent = 'Could not load the server list: ' + cleanErr(e) + (st && st.route.mode !== 'direct' ? ' (you are behind a proxy/Tor, which may be blocked by the list site)' : '');
      }
      renderVpn();
      renderState();
    }

    // ---------- actions ----------
    async function onConnect() {
      if (!selected) return;
      orb.className = 'orb busy';
      connectBtn.disabled = true;
      try {
        await window.nyx.vpn.connect(selected);
        api.toast('Connecting… this usually takes about 10 seconds.');
      } catch (e) {
        const msg = cleanErr(e);
        api.toast(msg === 'OPENVPN_MISSING' ? 'Install OpenVPN first (button above), or use a Proxy / Tor.' : 'Connect failed: ' + msg);
        return refreshStatus();
      }
      // follow the connection closely until it is up or clearly failing (max ~45 s)
      for (let i = 0; i < 30; i++) {
        await new Promise((r) => setTimeout(r, 1500));
        await refreshStatus();
        if (!st || !st.connectedId) return;
        if (st.vpnState === 'connected') {
          api.toast(`VPN connected: ${st.connectedName}`);
          return checkIp();
        }
        if (st.vpnState === 'error' && i > 6) {
          api.toast(`${st.vpnError} Pick another server.`);
          return;
        }
      }
      api.toast('Still connecting… the server may be slow or full. Try another one.');
    }

    async function onDisconnectAll() {
      await window.nyx.vpn.disconnect().catch(() => {});
      await window.nyx.proxy.use(null).catch(() => {});
      await window.nyx.vpn.setTor(false).catch(() => {});
      await window.nyx.vpn.setRotation({ minutes: 0 });
      api.toast('Disconnected. You are now on your normal connection.');
      refreshStatus();
    }

    async function importCfg() {
      const res = await window.nyx.vpn.importConfig();
      const ok = res.filter((r) => !r.error);
      const bad = res.filter((r) => r.error);
      if (ok.length) api.toast(`Imported ${ok.length} config(s). Dangerous lines were removed.`);
      if (bad.length) api.toast(bad[0].error);
      if (res.length) load(false);
    }

    async function onTor() {
      try {
        await window.nyx.vpn.setTor(torToggle.checked);
        api.toast(torToggle.checked ? 'Browser now goes through Tor.' : 'Tor mode off.');
      } catch (e) {
        api.toast(cleanErr(e) === 'TOR_MISSING' ? 'Tor is not running. Open Tor Browser first.' : 'Tor error: ' + cleanErr(e));
      }
      refreshStatus();
    }

    async function findProxies() {
      findBtn.disabled = true;
      proxyMsg.textContent = 'Downloading proxy lists…';
      try {
        proxies = await window.nyx.proxy.find(proxyType);
        const countries = new Set(proxies.map((p) => p.cc)).size;
        proxyMsg.textContent = `${proxies.length} working proxies in ${countries} countries. Fastest first.`;
      } catch (e) {
        proxyMsg.textContent = 'Proxy search failed: ' + cleanErr(e);
      }
      findBtn.disabled = false;
      proxyBar.firstChild.style.width = '0';
      renderProxies();
    }

    async function useProxy(url) {
      try {
        await window.nyx.proxy.use(url);
        api.toast(url ? 'Browser location changed via proxy.' : 'Proxy off.');
      } catch (e) { api.toast(cleanErr(e)); }
      refreshStatus();
    }

    async function useCustom() {
      try {
        const r = await window.nyx.proxy.custom(customInput.value.trim());
        api.toast(`Your proxy works: exit in ${r.country}, ${r.latencyMs} ms.`);
      } catch (e) { api.toast(cleanErr(e)); }
      refreshStatus();
    }

    async function applyRotation() {
      fillCountries();
      const r = await window.nyx.vpn.setRotation({ minutes: Number(rotMin.value), target: rotTarget.value, country: rotCountry.value });
      if (r.minutes && r.target === 'proxy' && !proxies.length) api.toast('Find working proxies first, then rotation can use them.');
      else if (r.minutes && r.target === 'vpn' && !(st && st.openvpnInstalled)) api.toast('VPN rotation needs OpenVPN installed. Proxy rotation works without it.');
      else if (r.minutes) api.toast(`Location will change every ${r.minutes} min.`);
      refreshStatus();
    }

    async function checkIp() {
      ipLine.textContent = 'Checking…';
      try {
        const r = await window.nyx.vpn.checkIp();
        ipLine.textContent = `Websites see you as: ${r.ip || 'unknown'} · IPv6: ${r.ipv6 || 'none (blocked)'}` +
          (r.ipv6Leak ? ' ⚠ IPv6 is leaking around the VPN!' : r.tunnelUp ? ' ✔ no leaks' : '');
      } catch (e) {
        ipLine.textContent = 'Could not check IP: ' + cleanErr(e);
      }
    }

    const offProg = window.nyx.proxy.onProgress((p) => {
      proxyMsg.textContent = `Testing proxies… ${p.done}/${p.total} checked, ${p.found} working`;
      proxyBar.firstChild.style.width = `${(p.done / p.total) * 100}%`;
    });
    const offChanged = window.nyx.vpn.onChanged(refreshStatus);

    refreshStatus().then(() => load(false));
    window.nyx.proxy.list().then((l) => { proxies = l; renderProxies(); });
    const timer = setInterval(refreshStatus, 8000);

    return {
      destroy() { clearInterval(timer); offProg(); offChanged(); },
      async exposure() {
        const conn = st && servers.find((s) => s.id === st.connectedId);
        const rows = [['Browser route', st ? st.route.label : '?'], ['System VPN', st ? (st.tunnelUp ? 'tunnel UP' : st.connectedId ? 'connecting' : 'off') : '?']];
        if (conn) rows.push(['VPN server', `${conn.host} (${conn.ip})`], ['Server country', conn.country], ['Server operator', conn.operator], ['Server log policy', conn.logPolicy]);
        if (st && st.route.meta) rows.push(['Proxy exit', `${st.route.meta.ip} · ${st.route.meta.city} ${st.route.meta.country}`], ['Proxy provider', st.route.meta.isp]);
        return [{
          title: 'Who can see your traffic right now',
          rows,
          note: st && st.route.mode === 'tor' ? 'Tor: no single relay knows both your IP and the sites you visit.'
            : st && st.route.mode === 'proxy' ? 'The proxy operator sees your real IP and which sites you visit (not page contents, thanks to HTTPS).'
              : st && st.connectedId ? 'The VPN server operator sees your real IP and which sites you visit (not page contents, thanks to HTTPS). Your ISP only sees encrypted VPN traffic.'
                : 'Direct: your internet provider sees which sites you visit (DNS is encrypted, but site names still leak via the connection). Websites see your real IP.',
        }];
      },
    };
  },
});
