'use strict';
// Tab manager + the "My data" exposure drawer.
(() => {
  const tabsEl = document.getElementById('tabs');
  const panelsEl = document.getElementById('panels');
  const toastEl = document.getElementById('toast');
  const drawer = document.getElementById('drawer');
  const drawerBody = document.getElementById('drawer-body');
  const tools = Object.fromEntries(window.NyxTools.map((t) => [t.id, t]));
  const open = [];
  let active = null;
  let seq = 0;

  function toast(msg) {
    toastEl.textContent = msg;
    toastEl.classList.add('show');
    clearTimeout(toast.t);
    toast.t = setTimeout(() => toastEl.classList.remove('show'), 4200);
  }

  function openTool(id, opts) {
    const tool = tools[id];
    if (!tool) return;
    if (tool.single) {
      const existing = open.find((o) => o.tool.id === id);
      if (existing) return activate(existing);
    }
    const entry = { key: ++seq, tool };
    const titleEl = h('span', { class: 'title' }, tool.name);
    entry.tabEl = h('div', { class: 'tab', title: tool.name, onclick: () => activate(entry), onauxclick: (e) => e.button === 1 && close(entry) },
      h('span', { class: 'ico' }, tool.icon),
      titleEl,
      h('button', { class: 'close', title: 'Close tab', onclick: (e) => { e.stopPropagation(); close(entry); } }, '×'));
    entry.panelEl = h('section', { class: 'panel' });
    tabsEl.append(entry.tabEl);
    panelsEl.append(entry.panelEl);
    open.push(entry);
    const api = {
      setTitle: (t) => { titleEl.textContent = t; entry.tabEl.title = t; },
      toast,
      openTool,
      refreshDrawer: () => { if (active === entry) refreshDrawer(); },
    };
    entry.instance = tool.create(entry.panelEl, api, opts) || {};
    activate(entry);
    return entry;
  }

  function activate(entry) {
    active = entry;
    for (const o of open) {
      const on = o === entry;
      o.tabEl.classList.toggle('active', on);
      o.panelEl.classList.toggle('active', on);
    }
    entry.tabEl.scrollIntoView({ inline: 'nearest' });
    document.querySelectorAll('.side-btn').forEach((b) => b.classList.toggle('active', b.dataset.tool === entry.tool.id));
    if (entry.instance.focus) entry.instance.focus();
    if (drawer.classList.contains('open')) refreshDrawer();
  }

  function close(entry) {
    const i = open.indexOf(entry);
    if (i < 0) return;
    if (entry.instance.destroy) entry.instance.destroy();
    entry.tabEl.remove();
    entry.panelEl.remove();
    open.splice(i, 1);
    if (!open.length) return openTool('home');
    if (active === entry) activate(open[Math.min(i, open.length - 1)]);
  }

  function cycle(back) {
    if (open.length < 2) return;
    const i = open.indexOf(active);
    activate(open[(i + (back ? -1 : 1) + open.length) % open.length]);
  }

  // ---------------- exposure drawer ----------------
  let netCache = { at: 0, data: null };
  let drawerSeq = 0;

  function section(sec) {
    const box = h('div', { class: 'dsec' }, h('div', { class: 'dtitle' }, sec.title));
    if (sec.verdict) box.append(h('div', { class: 'verdict ' + (sec.verdict.ok ? 'ok' : 'bad') }, sec.verdict.ok ? '✔ ' : '⚠ ', sec.verdict.text));
    if (sec.rows) {
      const tbl = h('div', { class: 'kv' });
      for (const [k, v] of sec.rows) {
        if (v === undefined || v === null || v === '') continue;
        tbl.append(h('div', { class: 'k' }, k), h('div', { class: 'v' }, String(v)));
      }
      box.append(tbl);
    }
    if (sec.list) {
      box.append(sec.list.length
        ? h('ul', { class: 'dlist' }, sec.list.slice(0, 80).map((x) => h('li', {}, x)))
        : h('p', { class: 'note' }, sec.empty || 'None'));
      if (sec.list.length > 80) box.append(h('p', { class: 'note' }, `…and ${sec.list.length - 80} more`));
    }
    if (sec.note) box.append(h('p', { class: 'note' }, sec.note));
    return box;
  }

  function idRows(d) {
    if (!d || d.error) return [['Error', d ? d.error : 'unavailable']];
    return [
      ['IP address', d.ip], ['IP version', d.ipVersion], ['Country', d.country && `${d.country} (${d.countryCode})`],
      ['Region', d.region], ['City', d.city], ['Postal code', d.postal], ['Approx. location', d.approxLocation],
      ['Time zone', d.timezone], ['Internet provider', d.isp], ['Organisation', d.org], ['Network (ASN)', d.asn], ['Provider domain', d.domain],
    ];
  }

  async function refreshDrawer(force) {
    if (!drawer.classList.contains('open')) return;
    const my = ++drawerSeq;
    drawerBody.replaceChildren(h('p', { class: 'note' }, 'Collecting everything that is visible about you…'));
    const sections = [];
    try {
      if (active && active.instance.exposure) sections.push(...(await active.instance.exposure()));
    } catch (e) { sections.push({ title: 'This tool', rows: [['Error', e.message]] }); }

    if (force || !netCache.data || Date.now() - netCache.at > 30000) {
      try { netCache = { at: Date.now(), data: await window.nyx.exposure.network() }; } catch (e) { netCache = { at: 0, data: { browser: { error: e.message }, direct: { error: e.message } } }; }
    }
    const net = netCache.data;
    const masked = net.browser.ip && net.direct.ip && net.browser.ip !== net.direct.ip;
    sections.push({
      title: 'What websites see (Private Browser)',
      verdict: net.browser.ip ? (masked ? { ok: true, text: 'Your real IP is hidden from websites' } : { ok: false, text: 'Websites see your real IP and location' }) : null,
      rows: idRows(net.browser),
    });
    sections.push({
      title: 'Your real connection (what other apps reveal)',
      rows: idRows(net.direct),
      note: 'If a system VPN is connected, this shows the VPN server instead of your home connection.',
    });

    const [s, st] = await Promise.all([window.nyx.settings.get(), window.nyx.vpn.status()]);
    const yes = (b) => (b ? 'ON' : 'off');
    sections.push({
      title: 'Protection status',
      rows: [
        ['Route', st.route.label], ['System VPN tunnel', st.tunnelUp ? 'UP' : (st.connectedId ? 'connecting…' : 'off')],
        ['Kill switch', yes(s.killSwitch)], ['Encrypted DNS', 'ON (Quad9 DoH, no plaintext fallback)'],
        ['WebRTC IP leak guard', 'ON'], ['Tracker blocking', yes(s.blockTrackers)], ['HTTPS-only', yes(s.httpsOnly)],
        ['3rd-party cookies blocked', yes(s.blockThirdPartyCookies)], ['Fingerprint shield', yes(s.fingerprintShield)],
        ['Cookie banners hidden', yes(s.hideCookieBanners)], ['Do-Not-Track / GPC', yes(s.sendDoNotTrack)],
        ['Location rotation', st.rotation.minutes ? `every ${st.rotation.minutes} min (${st.rotation.target})` : 'off'],
      ],
    });
    if (my !== drawerSeq) return;
    drawerBody.replaceChildren(...sections.map(section));
  }

  function toggleDrawer() {
    const on = !drawer.classList.contains('open');
    drawer.classList.toggle('open', on);
    document.body.classList.toggle('drawer-open', on);
    document.getElementById('exposure-btn').classList.toggle('on', on);
    if (on) refreshDrawer();
  }

  document.getElementById('exposure-btn').addEventListener('click', toggleDrawer);
  document.getElementById('drawer-refresh').addEventListener('click', () => refreshDrawer(true));
  document.getElementById('drawer-close').addEventListener('click', toggleDrawer);
  document.getElementById('drawer-copy').addEventListener('click', () => {
    const text = `CrbHub — what the world can see (${new Date().toLocaleString()})\n\n` + drawerBody.innerText;
    window.nyx.copy(text, 60).then(() => toast('Report copied to clipboard (clears in 60 s).'));
  });

  // Panic button
  document.getElementById('panic-btn').addEventListener('click', async () => {
    if (!confirm('PANIC\n\nThis will immediately:\n• wipe all browsing history, cookies and cache\n• lock every vault and notes store\n• disconnect VPN, proxy and Tor\n\nContinue?')) return;
    try { await window.nyx.panic(); toast('Panic done: browsing data wiped, vaults locked, connections dropped.'); netCache.at = 0; updateShield(); }
    catch (e) { toast('Panic error: ' + e.message); }
  });

  // ---------------- sidebar (built from the tool registry) ----------------
  const sideTools = document.getElementById('side-tools');
  const byId = Object.fromEntries(window.NyxTools.map((t) => [t.id, t]));
  window.NyxCategories.forEach((cat, ci) => {
    if (ci > 0) sideTools.append(h('div', { class: 'side-divider', title: cat.name }));
    cat.ids.filter((id) => byId[id]).forEach((id) => {
      const t = byId[id];
      sideTools.append(h('button', { class: 'side-btn', 'data-tool': id, title: `${t.name} — ${t.desc}` }, t.icon));
    });
  });

  // ---------------- wiring ----------------
  document.getElementById('help-btn').addEventListener('click', () => openTool('help'));
  document.getElementById('new-tab').addEventListener('click', () => openTool('home'));
  document.querySelectorAll('.side-btn').forEach((b) => b.addEventListener('click', () => openTool(b.dataset.tool)));

  const shieldEl = document.getElementById('shield-state');
  async function updateShield() {
    try {
      const st = await window.nyx.vpn.status();
      const on = st.tunnelUp || st.route.mode !== 'direct';
      shieldEl.classList.toggle('on', on);
      shieldEl.title = on ? `Protected: ${st.tunnelUp ? 'VPN tunnel' : st.route.label}` : 'Not protected (direct connection)';
    } catch { /* ignore */ }
  }
  window.nyx.vpn.onChanged(() => { updateShield(); netCache.at = 0; });
  setInterval(updateShield, 10000);
  updateShield();

  function shortcut(k, shift) {
    if (k === 't') openTool('browser');
    else if (k === 'w' && active) close(active);
    else if (k === 'tab') cycle(shift);
    else if (k === 'i' && shift) toggleDrawer();
    else if (active && active.instance.shortcut) active.instance.shortcut(k);
  }
  document.addEventListener('keydown', (e) => {
    if (!e.ctrlKey) return;
    const k = e.key.toLowerCase();
    if (['t', 'w', 'tab', 'f', 'l', 'i'].includes(k)) { e.preventDefault(); shortcut(k, e.shiftKey); }
  });
  window.nyx.onShortcut(({ key, shift }) => shortcut(key, shift));
  window.nyx.onOpenTab((url) => openTool('browser', { url }));
  window.nyx.onNotice((msg) => toast(String(msg)));

  window.nyx.onOpenTool((id) => { if (tools[id]) openTool(id); });
  window.nyx.onTrayPanic(() => document.getElementById('panic-btn').click());

  // Incoming-connection alerts run for as long as CrbHub is open, whatever tab you're on.
  window.nyx.conn.start().catch(() => {});
  window.nyx.conn.onIncoming((c) => {
    toast(`☎ Incoming connection from ${c.ip} (${c.scope}) to your port ${c.lport} — answered by ${c.process}. See Connection Monitor.`);
  });
  openTool('home');
})();
