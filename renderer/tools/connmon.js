'use strict';
// Connection Monitor: who is connected to your PC (incoming "calls"), where they are, which
// program they talk to, which doors (ports) are open, and a packet capture that shows every
// packet that was sent to your computer.
(() => {
  const SERVICES = { 20: 'FTP data', 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 67: 'DHCP', 80: 'HTTP', 110: 'POP3', 123: 'NTP', 135: 'Windows RPC', 137: 'NetBIOS', 138: 'NetBIOS', 139: 'NetBIOS', 143: 'IMAP', 443: 'HTTPS', 445: 'Windows file sharing (SMB)', 465: 'SMTPS', 554: 'RTSP', 587: 'SMTP', 993: 'IMAPS', 1194: 'OpenVPN', 1900: 'UPnP/SSDP', 2869: 'UPnP', 3389: 'Remote Desktop', 3478: 'STUN', 5040: 'Windows CDP', 5353: 'mDNS', 5355: 'LLMNR', 5357: 'Windows device discovery', 5900: 'VNC remote control', 7680: 'Windows Update delivery', 8080: 'HTTP alt', 27036: 'Steam', 25565: 'Minecraft' };
  const RISKY = { 21: 'old unencrypted file transfer', 23: 'unencrypted remote shell', 135: 'Windows RPC — often attacked on networks', 139: 'old Windows sharing', 445: 'Windows file sharing — keep it off on public Wi-Fi', 3389: 'Remote Desktop — anyone reaching it can try passwords', 5900: 'remote screen control' };
  const svc = (p) => SERVICES[p] || '';
  const ago = (ms) => { const s = Math.max(0, Math.round(ms / 1000)); return s < 60 ? `${s}s` : s < 3600 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`; };
  const bytes = (n) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(2)} MB`);
  const clean = (e) => String((e && e.message) || e).replace(/^Error invoking remote method '[^']+': (Error: )?/, '');

  function hexDump(b64) {
    const bin = atob(b64 || '');
    const lines = [];
    for (let i = 0; i < bin.length; i += 16) {
      const chunk = bin.slice(i, i + 16);
      const hex = [...chunk].map((c) => c.charCodeAt(0).toString(16).padStart(2, '0')).join(' ');
      const asc = [...chunk].map((c) => { const k = c.charCodeAt(0); return k >= 32 && k < 127 ? c : '.'; }).join('');
      lines.push(`${i.toString(16).padStart(4, '0')}  ${hex.padEnd(47)}  ${asc}`);
    }
    return lines.join('\n') || '(no payload — header-only packet)';
  }
  function asText(b64) {
    const bin = atob(b64 || '');
    let printable = 0;
    for (const c of bin) { const k = c.charCodeAt(0); if ((k >= 32 && k < 127) || k === 10 || k === 13 || k === 9) printable++; }
    return bin.length && printable / bin.length > 0.85 ? bin.replace(/[^\x09\x0a\x0d\x20-\x7e]/g, '.') : null;
  }

  registerTool({
    id: 'monitor',
    name: 'Connection Monitor',
    icon: '📞',
    desc: 'See every connection to your PC like incoming calls: caller IP, location, provider, which program answered, open ports, and a packet capture of all data sent to you.',
    single: true,
    create(panel, api) {
      let snap = { connections: [], incomingLog: [] };
      let view = 'live';
      let selectedIp = '';
      let lastCapture = null;
      const info = new Map(); // ip -> enrichment (or 'pending')

      function lookup(ip) {
        if (!ip || ip === '*' || info.has(ip)) return;
        info.set(ip, 'pending');
        window.nyx.conn.enrich(ip).then((r) => { info.set(ip, r); scheduleRender(); }).catch(() => info.set(ip, { ip }));
      }
      const who = (ip) => {
        const i = info.get(ip);
        if (!i || i === 'pending') return '…';
        const place = [i.city, i.country].filter(Boolean).join(', ');
        const org = i.isp || i.org || '';
        return [i.hostname, place, org].filter(Boolean).join(' · ') || i.scope || '';
      };

      // ---------- layout ----------
      const stat = (label) => { const b = h('b', {}, '0'); return [h('div', { class: 'stat' }, h('span', {}, label), b), b]; };
      const [sIn, vIn] = stat('Incoming now');
      const [sOut, vOut] = stat('Outgoing now');
      const [sDoors, vDoors] = stat('Open doors (ports)');
      const [sProg, vProg] = stat('Programs online');
      const seg = h('div', { class: 'seg' },
        [['live', 'Live connections'], ['calls', 'Incoming calls'], ['doors', 'Open doors'], ['capture', 'Packet capture']]
          .map(([v, t]) => h('button', { 'data-v': v, class: v === view ? 'on' : '', onclick: () => setView(v) }, t)));
      const body = h('div', { class: 'results' });
      const detail = h('div', { class: 'results' });

      // live filters
      const search = h('input', { class: 'filter', placeholder: 'Filter: IP, program, port, country…', oninput: () => render() });
      const dirSel = h('select', { class: 'filter', onchange: () => render() },
        h('option', { value: '' }, 'All directions'), h('option', { value: 'incoming' }, 'Incoming only'), h('option', { value: 'outgoing' }, 'Outgoing only'));
      const showLocal = h('input', { type: 'checkbox', onchange: () => render() });
      const showClosed = h('input', { type: 'checkbox', checked: true, onchange: () => render() });

      panel.append(h('div', { class: 'scroll' },
        h('h1', {}, 'Connection Monitor'),
        h('p', { class: 'sub' }, 'Every connection to and from your PC, live. When another computer connects to you, it pops up like an incoming call, with its IP, location and provider.'),
        h('div', { class: 'stats' }, sIn, sOut, sDoors, sProg),
        h('div', { class: 'row', style: 'margin-top:18px' }, seg),
        body, detail));

      function setView(v) {
        view = v;
        seg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.v === v));
        if (v !== 'live') selectedIp = '';
        render(true);
      }

      let renderQueued = false;
      function scheduleRender() { if (!renderQueued) { renderQueued = true; setTimeout(() => { renderQueued = false; render(); }, 250); } }

      const outsideConns = () => snap.connections.filter((c) => c.scope && c.scope !== 'this PC');
      function updateStats() {
        const live = snap.connections.filter((c) => !c.closed);
        vIn.textContent = live.filter((c) => c.direction === 'incoming' && c.scope !== 'this PC').length;
        vOut.textContent = live.filter((c) => c.direction === 'outgoing' && c.scope !== 'this PC').length;
        vDoors.textContent = new Set(live.filter((c) => c.direction === 'listening' && c.proto === 'TCP' && !/^127\.|^::1$/.test(c.lip)).map((c) => c.lport)).size;
        vProg.textContent = new Set(outsideConns().filter((c) => !c.closed).map((c) => c.process)).size;
      }

      // ---------- views ----------
      function renderLive() {
        const q = search.value.trim().toLowerCase();
        let list = snap.connections.filter((c) => c.direction !== 'listening' &&
          (showLocal.checked || c.scope !== 'this PC') &&
          (showClosed.checked || !c.closed) &&
          (!dirSel.value || c.direction === dirSel.value));
        if (q) list = list.filter((c) => `${c.rip} ${c.process} ${c.rport} ${c.lport} ${who(c.rip)} ${svc(c.rport)}`.toLowerCase().includes(q));
        list.sort((a, b) => (a.direction === 'incoming' ? 0 : 1) - (b.direction === 'incoming' ? 0 : 1) || a.closed - b.closed || b.firstSeen - a.firstSeen);
        const shown = list.slice(0, 300);
        shown.forEach((c) => lookup(c.rip));
        const now = Date.now();
        body.replaceChildren(
          h('div', { class: 'row' }, search, dirSel,
            h('label', { class: 'inline note' }, showLocal, 'show connections inside this PC'),
            h('label', { class: 'inline note' }, showClosed, 'show recently closed')),
          h('p', { class: 'note' }, `${list.length} connections${list.length > 300 ? ' (showing 300)' : ''}. Click one to see everything about that IP.`),
          h('table', {},
            h('thead', {}, h('tr', {}, ['', 'Program', 'Remote IP', 'Who / where', 'Their port', 'Your port', 'State', 'For'].map((t) => h('th', {}, t)))),
            h('tbody', {}, shown.map((c) => h('tr', { class: 'srv' + (c.rip === selectedIp ? ' sel' : '') + (c.closed ? ' dim' : ''), onclick: () => { selectedIp = c.rip; render(); renderDetail(); } },
              h('td', {}, Cyber.badge(c.direction === 'incoming' ? '⬇ in' : '⬆ out', c.direction === 'incoming' ? 'warn' : '')),
              h('td', {}, c.process),
              h('td', { class: 'mono' }, c.rip),
              h('td', {}, who(c.rip)),
              h('td', {}, `${c.rport}${svc(c.rport) && c.direction === 'outgoing' ? ' ' + svc(c.rport) : ''}`),
              h('td', {}, `${c.lport}${svc(c.lport) && c.direction === 'incoming' ? ' ' + svc(c.lport) : ''}`),
              h('td', {}, c.closed ? 'closed' : c.state || c.proto),
              h('td', {}, ago((c.closed ? c.closedAt : now) - c.firstSeen)))))));
      }

      async function renderDetail() {
        if (!selectedIp || view !== 'live') { detail.replaceChildren(); return; }
        const ip = selectedIp;
        let i = info.get(ip);
        if (!i || i === 'pending') { try { i = await window.nyx.conn.enrich(ip); info.set(ip, i); } catch { i = { ip }; } }
        if (ip !== selectedIp) return;
        const conns = snap.connections.filter((c) => c.rip === ip);
        detail.replaceChildren(h('div', { class: 'cyber-card' },
          h('div', { class: 'dtitle' }, `Everything about ${ip}`),
          Cyber.kv([
            ['Scope', i.scope], ['Hostname', i.hostname || '(none)'], ['Country', i.country && `${i.country}${i.cc ? ` (${i.cc})` : ''}`],
            ['Region / city', [i.region, i.city].filter(Boolean).join(' / ')], ['Provider (ISP)', i.isp], ['Organisation', i.org],
            ['Network', i.asn], ['Provider domain', i.domain], ['Time zone', i.timezone],
            ['Programs talking to it', [...new Set(conns.map((c) => c.process))].join(', ')],
            ['Connections', conns.map((c) => `${c.direction} ${c.proto} your :${c.lport} ↔ their :${c.rport} (${c.closed ? 'closed' : c.state || 'open'})`).join(' | ')]]),
          h('div', { class: 'row' },
            h('button', { class: 'btn', onclick: () => { capFilterIp = ip; setView('capture'); } }, 'Capture the data this IP sends'),
            Cyber.copyBtn(() => ip, 'Copy IP'),
            h('button', { class: 'btn ghost', onclick: () => { api.openTool('whois'); api.toast(`Paste ${ip} into WHOIS for the full registration record.`); window.nyx.copy(ip, 60); } }, 'WHOIS this IP'))));
      }

      function renderCalls() {
        const calls = snap.incomingLog;
        calls.forEach((c) => lookup(c.ip));
        body.replaceChildren(
          h('p', { class: 'note' }, 'Every time another computer opens a connection to yours, it is logged here (while CrbHub is running). Your home router normally blocks callers from the internet, so most calls come from devices on your own network — unless you forwarded a port.'),
          calls.length
            ? h('table', {},
              h('thead', {}, h('tr', {}, ['Time', 'Caller IP', 'Who / where', 'Called your port', 'Program that answered', 'From'].map((t) => h('th', {}, t)))),
              h('tbody', {}, calls.map((c) => h('tr', { class: 'srv', onclick: () => { selectedIp = c.ip; setView('live'); } },
                h('td', {}, new Date(c.time).toLocaleTimeString() + (c.existing ? ' (already connected)' : '')),
                h('td', { class: 'mono' }, c.ip),
                h('td', {}, who(c.ip)),
                h('td', {}, `${c.lport}${svc(c.lport) ? ' · ' + svc(c.lport) : ''}`),
                h('td', {}, c.process),
                h('td', {}, Cyber.badge(c.scope, c.scope === 'internet' ? 'warn' : ''))))))
            : h('div', { class: 'cyber-card' }, h('p', { class: 'note' }, 'No incoming calls yet. 👍 Nobody from outside has connected to your PC since monitoring started.')));
      }

      function renderDoors() {
        const doors = new Map();
        for (const c of snap.connections) {
          if (c.direction !== 'listening' || c.closed || /^127\.|^::1$/.test(c.lip)) continue;
          const k = `${c.proto}/${c.lport}`;
          const d = doors.get(k) || { proto: c.proto, port: c.lport, programs: new Set(), addrs: new Set() };
          d.programs.add(c.process);
          d.addrs.add(c.lip === '0.0.0.0' || c.lip === '::' ? 'all networks' : c.lip);
          doors.set(k, d);
        }
        const list = [...doors.values()].sort((a, b) => (RISKY[b.port] ? 1 : 0) - (RISKY[a.port] ? 1 : 0) || a.proto.localeCompare(b.proto) || a.port - b.port);
        body.replaceChildren(
          h('p', { class: 'note' }, 'Open doors are ports where a program on your PC waits for others to call in. Devices on your network can knock on these; the internet can only if your router forwards the port.'),
          h('table', {},
            h('thead', {}, h('tr', {}, ['Port', 'Type', 'What it is', 'Program', 'Listening on', 'Note'].map((t) => h('th', {}, t)))),
            h('tbody', {}, list.map((d) => h('tr', { class: 'srv' },
              h('td', {}, h('b', {}, d.port)),
              h('td', {}, d.proto),
              h('td', {}, svc(d.port) || (d.port >= 49152 ? 'temporary (Windows internal)' : '–')),
              h('td', {}, [...d.programs].join(', ')),
              h('td', {}, [...d.addrs].join(', ')),
              h('td', {}, RISKY[d.port] ? Cyber.badge('⚠ ' + RISKY[d.port], 'warn') : ''))))));
      }

      // ---------- packet capture ----------
      let capFilterIp = '';
      let capBusy = false;
      const capStatus = h('p', { class: 'note' });
      const capBar = h('div', { class: 'progressbar' }, h('div'));
      const durSel = h('select', { class: 'field' }, [10, 30, 60, 120].map((s) => h('option', { value: s }, `${s} seconds`)));
      durSel.value = '30';
      const offCapProg = window.nyx.capture.onProgress((p) => {
        if (p.phase === 'asking') capStatus.textContent = 'Windows is asking for permission — click "Yes" to start recording.';
        if (p.phase === 'capturing') { capStatus.textContent = `Recording every packet… ${p.elapsed}/${p.seconds} s (permission prompt included)`; capBar.firstChild.style.width = `${Math.min(100, (p.elapsed / (p.seconds + 3)) * 100)}%`; }
        if (p.phase === 'decoding') { capStatus.textContent = 'Decoding packets…'; capBar.firstChild.style.width = '100%'; }
      });

      async function runCapture() {
        if (capBusy) return;
        capBusy = true;
        render(true);
        try {
          lastCapture = await window.nyx.capture.run(Number(durSel.value));
          capStatus.textContent = '';
          api.toast(`Captured ${lastCapture.totalPackets} packets.`);
        } catch (e) {
          capStatus.textContent = clean(e);
        }
        capBusy = false;
        capBar.firstChild.style.width = '0';
        render(true);
      }

      const pktFilter = { ip: '', dir: '', text: '' };
      async function renderCapture() {
        const intro = h('div', { class: 'cyber-card' },
          h('div', { class: 'dtitle' }, 'Record everything sent to your computer'),
          h('p', { class: 'note' }, 'Uses Windows\' own Packet Monitor to record every packet on your network adapters. Windows will ask for admin permission each time (click Yes). Most traffic today is encrypted (HTTPS), so you see who sent what, when, how much, on which port, and the site names — but not the contents of encrypted pages. Unencrypted data (DNS lookups, plain HTTP, local network chatter) is fully readable.'),
          h('div', { class: 'row' }, durSel,
            h('button', { class: 'btn', disabled: capBusy, onclick: runCapture }, capBusy ? 'Recording…' : '● Start capture'),
            lastCapture ? h('button', { class: 'btn ghost', onclick: () => window.nyx.capture.showFile(lastCapture.file) }, 'Show .pcapng file (opens in Wireshark)') : null,
            h('button', { class: 'btn ghost', onclick: async () => { const n = await window.nyx.capture.deleteAll(); lastCapture = null; api.toast(`Deleted ${n} capture file(s).`); render(true); } }, 'Delete all captures')),
          capBar, capStatus,
          capFilterIp ? h('p', { class: 'note' }, `Will highlight traffic with ${capFilterIp}.`) : null);
        const parts = [intro];
        if (lastCapture) {
          const c = lastCapture;
          if (capFilterIp && !pktFilter.ip) pktFilter.ip = capFilterIp;
          c.peers.slice(0, 200).forEach((p) => lookup(p.ip));
          parts.push(h('div', { class: 'stats' },
            h('div', { class: 'stat' }, h('span', {}, 'Packets'), h('b', {}, c.totalPackets)),
            h('div', { class: 'stat' }, h('span', {}, 'Received'), h('b', {}, bytes(c.bytesIn))),
            h('div', { class: 'stat' }, h('span', {}, 'Sent'), h('b', {}, bytes(c.bytesOut))),
            h('div', { class: 'stat' }, h('span', {}, 'Computers involved'), h('b', {}, c.peers.length))));
          if (c.truncated) parts.push(h('p', { class: 'warnbox' }, 'Very busy capture: only the first 50,000 packets were decoded. Use a shorter capture for full detail.'));
          parts.push(h('div', { class: 'cyber-card' }, h('div', { class: 'dtitle' }, 'Who sent data to your computer'),
            h('table', {},
              h('thead', {}, h('tr', {}, ['IP', 'Names', 'Who / where', 'Received', 'Sent', 'Ports', 'Kind'].map((t) => h('th', {}, t)))),
              h('tbody', {}, c.peers.slice(0, 200).map((p) => h('tr', { class: 'srv' + (pktFilter.ip === p.ip ? ' sel' : ''), onclick: () => { pktFilter.ip = pktFilter.ip === p.ip ? '' : p.ip; render(true); } },
                h('td', { class: 'mono' }, p.ip),
                h('td', {}, p.names.join(', ') || '–'),
                h('td', {}, who(p.ip)),
                h('td', {}, `${bytes(p.bytesIn)} (${p.packetsIn})`),
                h('td', {}, `${bytes(p.bytesOut)} (${p.packetsOut})`),
                h('td', {}, p.ports.slice(0, 6).join(', ')),
                h('td', {}, p.protos.join(', '))))))));
          parts.push(h('div', { class: 'grid2' },
            h('div', { class: 'cyber-card' }, h('div', { class: 'dtitle' }, 'Websites contacted (HTTPS names)'),
              c.sites.length ? h('ul', { class: 'dlist' }, c.sites.map((s) => h('li', {}, `${s.name} ×${s.count}`))) : h('p', { class: 'note' }, 'None in this capture.')),
            h('div', { class: 'cyber-card' }, h('div', { class: 'dtitle' }, 'DNS lookups (names your PC asked for)'),
              c.dnsLookups.length ? h('ul', { class: 'dlist' }, c.dnsLookups.map((s) => h('li', {}, `${s.name} ×${s.count}`))) : h('p', { class: 'note' }, 'None (encrypted DNS hides these).'))));
          if (c.http.length) parts.push(h('div', { class: 'cyber-card' }, h('div', { class: 'dtitle' }, 'Unencrypted web traffic (fully readable)'),
            h('ul', { class: 'dlist' }, c.http.map((x) => h('li', { class: 'mono' }, x.kind === 'request' ? `${x.dir === 'in' ? '⬇' : '⬆'} ${x.method} http://${x.host}${x.path}` : `${x.dir === 'in' ? '⬇' : '⬆'} ${x.status} ${x.type}`)))));
          // packet list
          const pIp = h('input', { class: 'filter', placeholder: 'IP', value: pktFilter.ip });
          const pDir = h('select', { class: 'filter' }, h('option', { value: '' }, 'Both directions'), h('option', { value: 'in' }, 'Sent TO you'), h('option', { value: 'out' }, 'Sent BY you'));
          pDir.value = pktFilter.dir;
          const pText = h('input', { class: 'filter', placeholder: 'Search packets (port, protocol, text)…', value: pktFilter.text });
          const pktBody = h('tbody');
          const pktNote = h('p', { class: 'note' });
          const dump = h('div');
          const apply = () => { pktFilter.ip = pIp.value.trim(); pktFilter.dir = pDir.value; pktFilter.text = pText.value.trim(); loadPackets(); };
          [pIp, pText].forEach((i) => i.addEventListener('keydown', (e) => e.key === 'Enter' && apply()));
          pDir.addEventListener('change', apply);
          async function loadPackets() {
            const page = await window.nyx.capture.packets(c.id, { filterIp: pktFilter.ip, dir: pktFilter.dir, text: pktFilter.text, limit: 400 });
            pktNote.textContent = `${page.total} packets match${page.total > 400 ? ' (showing first 400)' : ''}. Click a packet to see its raw data.`;
            pktBody.replaceChildren(...page.packets.map((p) => h('tr', { class: 'srv', onclick: () => {
              const txt = asText(p.payload);
              dump.replaceChildren(h('div', { class: 'cyber-card' },
                h('div', { class: 'dtitle' }, `Packet #${p.n + 1} — ${p.dir === 'in' ? 'sent to you' : p.dir === 'out' ? 'sent by you' : 'local'} · ${p.proto} ${p.src}:${p.sport} → ${p.dst}:${p.dport} · ${p.len} bytes`),
                h('p', { class: 'note' }, p.info || ''),
                txt ? [h('div', { class: 'dtitle' }, 'As text'), Cyber.mono(txt)] : h('p', { class: 'note' }, p.payloadLen ? 'Payload is binary or encrypted — shown as hex below.' : ''),
                h('div', { class: 'dtitle' }, `Raw bytes (${p.payloadLen} byte payload${p.payloadLen > 2048 ? ', first 2048 shown' : ''})`),
                Cyber.mono(hexDump(p.payload))));
              dump.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
            } },
              h('td', {}, `${(p.rel / 1000).toFixed(3)}s`),
              h('td', {}, Cyber.badge(p.dir === 'in' ? '⬇ in' : p.dir === 'out' ? '⬆ out' : 'local', p.dir === 'in' ? 'warn' : '')),
              h('td', { class: 'mono' }, `${p.src}${p.sport ? ':' + p.sport : ''}`),
              h('td', { class: 'mono' }, `${p.dst}${p.dport ? ':' + p.dport : ''}`),
              h('td', {}, p.service || p.proto),
              h('td', {}, p.len),
              h('td', {}, p.info))));
          }
          parts.push(h('div', { class: 'cyber-card' }, h('div', { class: 'dtitle' }, 'Every packet'),
            h('div', { class: 'row' }, pIp, pDir, pText, h('button', { class: 'btn ghost', onclick: apply }, 'Filter'), h('button', { class: 'btn ghost', onclick: () => { pIp.value = ''; pText.value = ''; pDir.value = ''; apply(); } }, 'Clear')),
            pktNote,
            h('table', {}, h('thead', {}, h('tr', {}, ['Time', 'Dir', 'From', 'To', 'Protocol', 'Bytes', 'What it is'].map((t) => h('th', {}, t)))), pktBody),
            dump));
          loadPackets();
        }
        body.replaceChildren(...parts);
      }

      function render(force) {
        updateStats();
        if (view === 'live') renderLive();
        else if (view === 'calls') renderCalls();
        else if (view === 'doors') renderDoors();
        else if (view === 'capture' && force) renderCapture();
      }

      const offUpdate = window.nyx.conn.onUpdate((s) => { snap = s; if (view !== 'capture') render(); else updateStats(); if (selectedIp && view === 'live') renderDetail(); });
      window.nyx.conn.start().then((s) => { snap = s; render(true); });

      return {
        destroy() { offUpdate(); offCapProg(); window.nyx.conn.stop(); },
        async exposure() {
          const live = snap.connections.filter((c) => !c.closed);
          const incoming = live.filter((c) => c.direction === 'incoming' && c.scope !== 'this PC');
          const doors = [...new Set(live.filter((c) => c.direction === 'listening' && c.proto === 'TCP' && !/^127\.|^::1$/.test(c.lip)).map((c) => c.lport))];
          const out = [{
            title: 'Who is connected to your PC',
            verdict: incoming.length ? { ok: false, text: `${incoming.length} incoming connection(s) from other computers` } : { ok: true, text: 'No other computer is connected to you right now' },
            list: incoming.map((c) => `${c.rip}:${c.rport} → your port ${c.lport} (${c.process}) · ${c.scope}`),
            empty: 'Nobody.',
          }, {
            title: 'Open doors on this PC',
            rows: [['Listening TCP ports', doors.length], ['Risky ones', doors.filter((p) => RISKY[p]).map((p) => `${p} (${SERVICES[p]})`).join(', ') || 'none']],
            note: 'Your router blocks these from the internet unless a port is forwarded.',
          }];
          if (lastCapture) out.push({ title: 'Last packet capture', rows: [['Packets', lastCapture.totalPackets], ['Received', bytes(lastCapture.bytesIn)], ['Sent', bytes(lastCapture.bytesOut)], ['Computers', lastCapture.peers.length], ['Saved file', lastCapture.file]] });
          return out;
        },
      };
    },
  });
})();
