'use strict';
// System tools: local network scanner, Windows security audit, secure removable-drive wipe, hosts ad-blocker.

// ---------------- Local network scanner ----------------
registerTool({
  id: 'lan', name: 'Network Scanner', icon: '📡', single: true,
  desc: 'Discover every device on your home Wi-Fi/LAN — IP, name, hardware address and likely maker.',
  create(panel, api) {
    const bar = h('div', { class: 'progressbar' }); const fill = h('div', {}); bar.append(fill);
    const status = h('div', { class: 'json-status' });
    const out = h('div', {});
    const off = window.nyx.sys.onLanProgress((p) => { fill.style.width = Math.round(p.scanned / p.total * 100) + '%'; status.textContent = `Scanning… ${p.scanned}/${p.total} addresses, ${p.found} device(s) found.`; status.className = 'json-status'; });
    const run = async () => {
      out.replaceChildren(); fill.style.width = '0'; status.textContent = 'Starting…'; btn.disabled = true;
      try {
        const r = await window.nyx.sys.lan();
        status.textContent = `✔ Found ${r.count} device(s) on ${r.subnet}.`; status.className = 'json-status ok';
        const tbl = h('table', {}, h('tr', {}, ['Device', 'IP address', 'Hardware (MAC)', 'Likely maker'].map((x) => h('th', {}, x))));
        for (const d of r.devices) tbl.append(h('tr', { class: 'srv' },
          h('td', {}, d.you ? h('b', {}, 'This PC') : (d.host || '(unknown)')),
          h('td', { class: 'mono' }, d.ip),
          h('td', { class: 'mono' }, d.mac || '—'),
          h('td', {}, d.vendor || '—')));
        out.replaceChildren(tbl);
      } catch (e) { status.textContent = '⚠ ' + Cyber.clean(e); status.className = 'json-status bad'; }
      btn.disabled = false;
    };
    const btn = h('button', { class: 'btn', onclick: run }, '📡 Scan my network');
    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, '📡 Network Scanner'),
      h('p', { class: 'sub' }, 'See everything connected to your home network — phones, TVs, consoles, smart devices, and anything you don\'t recognise.'),
      h('div', { class: 'row' }, btn), bar, status, out,
      h('p', { class: 'note disclaimer' }, 'This only pings addresses on your own local network (your /24 subnet) and reads your ARP table — it does not touch the internet. An unexpected device can be a sign someone else is on your Wi-Fi.')));
    return { destroy() { off && off(); }, exposure() { return [{ title: 'Network Scanner', rows: [['Scope', 'Your local network only'], ['Sent online', 'Nothing']] }]; } };
  },
});

// ---------------- Weekly privacy report card (part of the audit) ----------------
function reportCard(r) {
  if (!r.report) return null;
  const word = { ok: 'good', warn: 'needs attention', unknown: 'unknown' };
  const hist = (r.history || []).slice(-12);
  return h('div', { class: 'cyber-card', style: 'margin-top:16px' },
    h('div', { style: 'display:flex;gap:16px;align-items:center' },
      h('b', { style: 'font-size:44px;line-height:1' }, r.report.grade),
      h('div', {}, h('b', {}, 'Privacy report card · ' + r.report.pct + '% of known checks are good'),
        h('div', { class: 'note' }, r.report.since ? 'Compared with ' + new Date(r.report.since).toLocaleDateString() + '. CrbHub re-checks by itself when the last check is a week old.' : 'First report. CrbHub re-checks by itself every week.'))),
    r.report.changes.length
      ? h('ul', { style: 'margin:10px 0 0' }, r.report.changes.map((c) => h('li', {}, c.name + ': ' + word[c.from] + ' → ' + word[c.to] + (c.to === 'ok' ? ' ✔' : c.to === 'warn' ? ' ⚠' : ''))))
      : (r.report.since ? h('p', { class: 'note' }, 'No change since the last check.') : null),
    hist.length > 1 ? h('div', { style: 'display:flex;gap:4px;align-items:flex-end;height:48px;margin-top:12px', title: 'Score over time' },
      hist.map((x) => h('div', { title: new Date(x.at).toLocaleDateString() + ': ' + x.grade + ' (' + x.pct + '%)', style: 'flex:1;background:var(--ok);opacity:.75;border-radius:3px 3px 0 0;height:' + Math.max(4, x.pct) + '%' }))) : null);
}

// ---------------- Windows security audit ----------------
registerTool({
  id: 'audit', name: 'Security Audit', icon: '✅', single: true,
  desc: 'Read-only check of your Windows defences: antivirus, firewall, UAC, telemetry, encryption.',
  create(panel) {
    const out = h('div', {});
    const run = async () => {
      out.replaceChildren(h('p', { class: 'note' }, 'Checking your system…'));
      try {
        const r = await window.nyx.sys.audit();
        const mark = { ok: '✔', warn: '⚠', unknown: '•' };
        out.replaceChildren(
          h('div', { class: 'stats' },
            h('div', { class: 'stat' }, h('span', {}, 'Good'), h('b', { style: 'color:var(--ok)' }, String(r.score.ok))),
            h('div', { class: 'stat' }, h('span', {}, 'Needs attention'), h('b', { style: 'color:var(--warn)' }, String(r.score.warn))),
            h('div', { class: 'stat' }, h('span', {}, 'Unknown'), h('b', {}, String(r.score.unknown))),
            h('div', { class: 'stat' }, h('span', {}, 'System'), h('b', { style: 'font-size:13px' }, r.os || '—'))),
          reportCard(r),
          h('div', { class: 'results', style: 'margin-top:16px' }, r.checks.map((c) => h('div', { class: 'cyber-card', style: 'display:grid;grid-template-columns:28px 1fr;gap:10px;align-items:start' },
            h('div', { style: `font-size:18px;color:var(--${c.status === 'ok' ? 'ok' : c.status === 'warn' ? 'warn' : 'muted'})` }, mark[c.status]),
            h('div', {}, h('b', {}, c.name), c.detail ? h('div', { class: 'note' }, c.detail) : null)))));
      } catch (e) { out.replaceChildren(h('div', { class: 'json-status bad' }, '⚠ ' + Cyber.clean(e))); }
    };
    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, '✅ Security Audit'),
      h('p', { class: 'sub' }, 'A quick health check of the protections built into Windows, in plain language.'),
      h('div', { class: 'row' }, h('button', { class: 'btn', onclick: run }, '🔎 Run audit')),
      out,
      h('p', { class: 'note disclaimer' }, 'Read-only — this changes nothing on your PC. Some checks (like BitLocker drive encryption) can only be read with admin rights, so they may show as "unknown".')));
    run();
    return { exposure() { return [{ title: 'Security Audit', rows: [['Action', 'Read-only'], ['Sent online', 'Nothing']] }]; } };
  },
});

// ---------------- Secure removable-drive wipe ----------------
registerTool({
  id: 'wipe', name: 'Secure Drive Wipe', icon: '🧨', single: true,
  desc: 'Permanently erase a USB/SD drive you own by overwriting every sector. Removable drives only.',
  create(panel, api) {
    let drives = []; let sel = null;
    const listEl = h('div', {});
    const confirmBox = h('div', {});
    const refresh = async () => {
      listEl.replaceChildren(h('p', { class: 'note' }, 'Looking for removable drives…'));
      try {
        drives = await window.nyx.sys.drives();
        sel = null; confirmBox.replaceChildren();
        if (!drives.length) { listEl.replaceChildren(h('p', { class: 'note' }, 'No removable USB/SD drives detected. Plug one in and press Refresh. (Your internal and external hard drives are deliberately not listed, so they can never be wiped here.)')); return; }
        listEl.replaceChildren(h('table', {}, h('tr', {}, ['', 'Drive', 'Label', 'Size', 'Format'].map((x) => h('th', {}, x))),
          ...drives.map((d) => {
            const row = h('tr', { class: 'srv', onclick: () => select(d, row) }, h('td', {}, '○'), h('td', { class: 'mono' }, d.letter), h('td', {}, d.label), h('td', {}, d.sizeGB + ' GB'), h('td', {}, d.fs));
            return row;
          })));
      } catch (e) { listEl.replaceChildren(h('div', { class: 'json-status bad' }, '⚠ ' + Cyber.clean(e))); }
    };
    const select = (d, row) => {
      sel = d;
      [...listEl.querySelectorAll('tr.srv')].forEach((r) => { r.classList.remove('sel'); r.firstChild.textContent = '○'; });
      row.classList.add('sel'); row.firstChild.textContent = '●';
      const typed = h('input', { class: 'field mono', placeholder: `Type ${d.letter} to confirm`, style: 'max-width:220px' });
      const ack = h('input', { type: 'checkbox' });
      const go = h('button', { class: 'btn', disabled: true }, `🧨 Permanently wipe ${d.letter}`);
      const result = h('div', { class: 'results' });
      const recheck = () => { go.disabled = !(ack.checked && typed.value.trim().toUpperCase() === d.letter.toUpperCase()); };
      typed.addEventListener('input', recheck); ack.addEventListener('change', recheck);
      go.addEventListener('click', async () => {
        if (!confirm(`FINAL CONFIRMATION\n\nEverything on drive ${d.letter} (${d.label}, ${d.sizeGB} GB) will be permanently erased and overwritten.\n\nThis CANNOT be undone. Continue?`)) return;
        go.disabled = true; result.replaceChildren(h('p', { class: 'note' }, 'Windows will ask for admin permission — click Yes. Overwriting every sector can take several minutes; please wait…'));
        try { const r = await window.nyx.danger.wipe(d.letter, 'WIPED'); result.replaceChildren(h('div', { class: 'json-status ok' }, `✔ Drive ${r.drive} was fully wiped and re-formatted (label "${r.label}"). Its old contents are overwritten and cannot be recovered.`)); refresh(); }
        catch (e) { result.replaceChildren(h('div', { class: 'json-status bad' }, '⚠ ' + Cyber.clean(e))); go.disabled = false; }
      });
      confirmBox.replaceChildren(
        h('div', { class: 'warnbox' }, `You are about to ERASE drive ${d.letter} — "${d.label}", ${d.sizeGB} GB. Everything on it will be gone for good. Make sure it is the right drive and that you have copied off anything you want to keep.`),
        h('div', { class: 'row' }, typed),
        h('label', { class: 'opt', style: 'margin-top:10px' }, ack, `I understand everything on ${d.letter} will be permanently destroyed.`),
        h('div', { class: 'row', style: 'margin-top:12px' }, go), result);
    };
    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, '🧨 Secure Drive Wipe'),
      h('p', { class: 'sub' }, 'Before selling, giving away or throwing out a USB stick or SD card, erase it so nothing can be recovered — a normal delete or quick format leaves the data behind.'),
      h('div', { class: 'row' }, h('button', { class: 'btn ghost', onclick: refresh }, '↻ Refresh drives')),
      listEl, confirmBox,
      h('div', { class: 'warnbox' }, '🛡️ Safety: only removable USB/SD drives appear here. Your internal Windows drive and external hard drives are never listed and cannot be touched by this tool. The wipe needs a Windows admin "Yes".'),
      h('p', { class: 'note disclaimer' }, 'Performs a full format that overwrites every sector of the drive with zeros. On flash storage (USB/SD/SSD), wear-levelling means a tiny amount of data may physically remain — for an ordinary USB stick this is a thorough, standard wipe.')));
    refresh();
    return { exposure() { return [{ title: 'Secure Drive Wipe', rows: [['Scope', 'Removable drives you select'], ['Sent online', 'Nothing']] }]; } };
  },
});

// ---------------- Hosts-based ad/tracker blocker ----------------
registerTool({
  id: 'block', name: 'Ad & Tracker Blocker', icon: '🚫', single: true,
  desc: 'Block known ad and tracker servers system-wide via the Windows hosts file. Private, no extra software.',
  create(panel, api) {
    const status = h('div', { class: 'json-status' });
    const info = h('div', {});
    const btns = h('div', { class: 'row' });
    const render = (s) => {
      status.className = 'json-status ' + (s.enabled ? 'ok' : '');
      status.textContent = !s.readable ? 'Cannot read the hosts file on this PC.' : s.enabled ? `✔ Blocking is ON — ${s.count} ad/tracker domains blocked.` : `Blocking is off. ${s.available} known ad/tracker domains are ready to block.`;
      btns.replaceChildren(
        h('button', { class: 'btn', onclick: enable }, s.enabled ? '↻ Re-apply block list' : '🚫 Turn on blocking'),
        s.enabled ? h('button', { class: 'btn ghost', onclick: disable }, 'Turn off blocking') : null);
    };
    const refresh = async () => { try { render(await window.nyx.hosts.status()); } catch (e) { status.textContent = '⚠ ' + Cyber.clean(e); status.className = 'json-status bad'; } };
    const enable = async () => { info.replaceChildren(h('p', { class: 'note' }, 'Windows will ask for admin permission — click Yes…')); try { render(await window.nyx.hosts.enable()); info.replaceChildren(h('div', { class: 'json-status ok' }, '✔ Applied. Ads and trackers from the blocked servers will no longer load, in every browser and app.')); } catch (e) { info.replaceChildren(h('div', { class: 'json-status bad' }, '⚠ ' + Cyber.clean(e))); } };
    const disable = async () => { info.replaceChildren(h('p', { class: 'note' }, 'Windows will ask for admin permission — click Yes…')); try { render(await window.nyx.hosts.disable()); info.replaceChildren(h('div', { class: 'json-status' }, 'Blocking turned off.')); } catch (e) { info.replaceChildren(h('div', { class: 'json-status bad' }, '⚠ ' + Cyber.clean(e))); } };

    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, '🚫 Ad & Tracker Blocker'),
      h('p', { class: 'sub' }, 'Point known advertising and tracking servers to nowhere, for your whole PC — every browser and app at once, with no extension and nothing phoning home.'),
      status, btns, info,
      h('p', { class: 'note disclaimer' }, 'Works by adding a CrbHub-managed section to the Windows hosts file that sends a built-in list of ad/tracker domains to 0.0.0.0 (nowhere). Changing the hosts file needs a Windows admin "Yes". Turn it off here anytime to remove the block cleanly. It won\'t catch everything a full ad-blocker does, but it\'s private and system-wide.')));
    refresh();
    return { exposure() { return [{ title: 'Ad & Tracker Blocker', rows: [['Method', 'Windows hosts file (local)'], ['Sent online', 'Nothing']] }]; } };
  },
});
