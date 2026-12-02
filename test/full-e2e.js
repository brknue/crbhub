'use strict';
// Full end-to-end test. Drives the real app like a user and records every error.
// Run: npx electron test/full-e2e.js <outDir>
const { app } = require('electron');
const fs = require('fs');
const os = require('os');
const path = require('path');
const out = process.argv[process.argv.length - 1];
process.env.CRB_TEST = '1'; // skip the "VPN still connected" close prompt
app.setPath('userData', fs.mkdtempSync(path.join(os.tmpdir(), 'crb-e2e-')));
require('../main.js');

const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const R = { errors: [], steps: {} };
const step = (name, v) => { R.steps[name] = v; console.log('STEP', name, JSON.stringify(v).slice(0, 300)); };

app.on('browser-window-created', (_e, win) => {
  win.webContents.on('console-message', (e) => { if (e.level === 'error' || e.level === 3) R.errors.push('renderer: ' + String(e.message).slice(0, 300)); });
  win.webContents.on('render-process-gone', (_e, d) => R.errors.push('renderer crashed: ' + d.reason));
  win.webContents.once('did-finish-load', async () => {
    const shot = async (n) => { try { fs.writeFileSync(path.join(out, n), (await win.webContents.capturePage()).toPNG()); } catch (e) { /* ignore */ } };
    const js = (c) => win.webContents.executeJavaScript(c);
    const until = async (c, ms) => { const end = Date.now() + ms; while (Date.now() < end) { try { if (await js(c)) return true; } catch (e) { /* retry */ } await wait(500); } return false; };
    const open = (id) => js(`document.querySelector('#sidebar [data-tool=${id}]').click()`);
    const click = (sel, text) => js(`(() => { const b = [...document.querySelectorAll('.panel.active ${sel}')].find(b => b.textContent.includes(${JSON.stringify(text)})); if (!b) return false; b.click(); return true; })()`);
    const text = (sel) => js(`(document.querySelector('.panel.active ${sel}') || {}).innerText || ''`);
    const recon = async (id, target, ms, okRe) => {
      await open(id); await wait(400);
      await js(`(() => { const i = document.querySelector('.panel.active .tool-controls .field'); i.value = ${JSON.stringify(target)}; const b = document.querySelector('.panel.active .authrow input'); if (!b.checked) b.click(); })()`);
      await click('button', 'Run');
      const ok = await until(`/${okRe}/i.test(document.querySelector('.panel.active .results').innerText)`, ms);
      const t = (await text('.results')).replace(/\s+/g, ' ').slice(0, 220);
      return { ok, preview: t };
    };
    try {
      await wait(1000);
      // 1. every tool opens without error
      const ids = await js(`window.NyxTools.map(t => t.id)`);
      for (const id of ids) { await js(`document.querySelector('[data-tool=${id}]') ? document.querySelector('[data-tool=${id}]').click() : null`); await wait(350); }
      step('allToolsOpened', { count: ids.length, tabs: await js(`document.querySelectorAll('.tab').length`) });
      await shot('01-all-tabs.png');

      // 2. VPN via the UI
      await open('vpn');
      await until(`document.querySelectorAll('.panel.active tr.srv').length > 0`, 25000);
      await js(`document.querySelector('.panel.active tr.srv').click()`);
      await click('button', 'Connect');
      const vpnUp = await until(`document.querySelector('.panel.active h1').textContent === 'Protected'`, 60000);
      await wait(2500);
      const vpnTitle = await text('.status-big');
      await click('button', 'Check my IP');
      await until(`/Websites see you as: [0-9]/.test(document.querySelector('.panel.active').innerText)`, 20000);
      const ipLine = await js(`[...document.querySelectorAll('.panel.active p.note')].map(p => p.textContent).find(t => t.startsWith('Websites see'))`);
      step('vpnConnect', { vpnUp, vpnTitle: vpnTitle.replace(/\s+/g, ' '), ipLine });
      await shot('02-vpn-connected.png');

      // 3. browser through VPN + My data panel
      await open('browser'); await wait(5000);
      await js(`document.querySelector('.panel.active webview').loadURL('https://en.wikipedia.org/wiki/Virtual_private_network')`).catch(() => {});
      await wait(7000);
      await js(`document.getElementById('exposure-btn').click()`);
      await until(`[...document.querySelectorAll('#drawer .dtitle')].some(t => /What websites see/.test(t.textContent)) && !/Collecting/.test(document.getElementById('drawer-body').innerText)`, 30000);
      const drawer = await js(`document.getElementById('drawer-body').innerText`);
      const pick = (label) => ((drawer.split('WHAT WEBSITES SEE')[1] || '').match(new RegExp(label + '\\n([^\\n]+)')) || [])[1];
      step('browserThroughVpn', { title: await js(`document.querySelector('.tab.active .title').textContent`), seenIp: pick('IP address'), seenCountry: pick('Country'), verdict: (drawer.match(/(✔|⚠)[^\n]+/) || [])[0], webrtc: (drawer.match(/WEBRTC IP LEAK TEST\n([^\n]+)/) || [])[1] });
      await shot('03-browser-vpn-mydata.png');
      await js(`document.getElementById('exposure-btn').click()`);

      // 4. speed test through VPN
      await open('speed'); await click('button', 'Start');
      await until(`document.querySelector('.panel.active .dlist li')`, 60000);
      step('speedViaVpn', await text('.dlist'));

      // 5. disconnect via UI
      await open('vpn'); await click('button', 'Disconnect all');
      const down = await until(`document.querySelector('.panel.active h1').textContent === 'Not protected'`, 30000);
      step('vpnDisconnect', { down });

      // 6. kill switch blocks browser when unprotected
      await js(`window.nyx.settings.set('killSwitch', true)`);
      await open('browser');
      await js(`document.querySelector('.panel.active webview').loadURL('https://example.com')`).catch(() => {});
      const blocked = await until(`document.querySelector('.panel.active .errorpage.open')`, 15000);
      const listWithKill = await js(`window.nyx.vpn.list(true).then(l => l.length).catch(e => 'ERR ' + e.message)`);
      step('killSwitch', { blockedWhenUnprotected: blocked, message: (await text('.errorpage')).replace(/\s+/g, ' ').slice(0, 160), vpnListStillLoads: listWithKill });
      await shot('04-killswitch.png');
      await js(`window.nyx.settings.set('killSwitch', false)`);

      // 7. vault: create, wrong password, right password
      await open('vault'); await wait(800);
      await js(`(() => { const i = document.querySelectorAll('.panel.active input[type=password]'); i[0].value = 'Tr1cky-Horse-Battery-55'; i[1].value = 'Tr1cky-Horse-Battery-55'; })()`);
      await click('button', 'Create');
      await until(`document.querySelector('.panel.active .split')`, 20000);
      await click('button', '+ New'); await wait(800);
      await click('button', 'Lock'); await wait(800);
      await js(`document.querySelector('.panel.active input[type=password]').value = 'wrong-password'`);
      await click('button', 'Unlock');
      await until(`/Wrong password/.test(document.querySelector('.panel.active').innerText)`, 15000);
      const wrongMsg = /Wrong password/.test(await text(''));
      await js(`document.querySelector('.panel.active input[type=password]').value = 'Tr1cky-Horse-Battery-55'`);
      await click('button', 'Unlock');
      const reopened = await until(`document.querySelectorAll('.panel.active .item').length >= 1`, 20000);
      step('vault', { wrongPasswordRejected: wrongMsg, unlockedWithEntry: reopened });

      // 8. notes
      await open('notes'); await wait(800);
      await js(`(() => { const i = document.querySelectorAll('.panel.active input[type=password]'); i[0].value = 'Notes-Pass-Word-91'; i[1].value = 'Notes-Pass-Word-91'; })()`);
      await click('button', 'Create');
      await until(`document.querySelector('.panel.active .split')`, 20000);
      await click('button', '+ New'); await wait(500);
      await js(`(() => { const t = document.querySelector('.panel.active textarea'); t.value = 'secret note'; t.dispatchEvent(new Event('input')); })()`);
      const saved = await until(`/Encrypted & saved/.test(document.querySelector('.panel.active').innerText)`, 8000);
      step('notes', { autosaved: saved });

      // 9. all 10 cyber tools
      step('scan', await recon('scan', 'scanme.nmap.org', 45000, 'Open ports|No open'));
      step('ping', await recon('ping', '8.8.8.8', 20000, 'Raw output'));
      const t0 = Date.now();
      const tr = await recon('trace', '1.1.1.1', 90000, 'Reached|Stopped after|Finished after');
      step('trace', { ...tr, seconds: Math.round((Date.now() - t0) / 1000), summary: (await text('.results')).split('\n').filter((l) => /Reached|Stopped|Finished/.test(l))[0] });
      step('whoisIp', await recon('whois', '193.0.6.139', 25000, 'ripe'));
      step('dns', await recon('dns', 'github.com', 15000, 'A record'));
      step('whois', await recon('whois', 'github.com', 25000, 'Full WHOIS'));
      step('subs', await recon('subs', 'github.com', 45000, 'Live subdomains'));
      step('http', await recon('http', 'https://github.com', 20000, 'Security grade'));
      step('tls', await recon('tls', 'github.com', 20000, 'Expires'));
      await shot('05-tls.png');
      await open('hash'); await wait(400);
      await js(`(() => { const i = document.querySelector('.panel.active textarea'); i.value = 'abc'; i.dispatchEvent(new Event('input')); })()`);
      await until(`document.querySelectorAll('.panel.active .hashrow').length >= 5`, 5000);
      step('hash', await js(`[...document.querySelectorAll('.panel.active .hashrow')].map(r => r.querySelector('.halgo').textContent + '=' + r.querySelector('input').value.slice(0, 16))`));
      await open('encoder'); await wait(400);
      await js(`(() => { const s = document.querySelector('.panel.active select'); s.value = 'ROT13'; s.dispatchEvent(new Event('change')); const i = document.querySelector('.panel.active textarea'); i.value = 'Hello'; i.dispatchEvent(new Event('input')); })()`);
      step('encoder', await js(`document.querySelectorAll('.panel.active textarea')[1].value`));

      // 10. panic
      await js(`window.nyx.panic()`);
      step('panic', { vaultLocked: !(await js(`window.nyx.store.info('vault')`)).unlocked });
      await shot('06-end.png');
    } catch (e) {
      R.fatal = String((e && e.stack) || e).slice(0, 600);
    }
    // safety: make sure the VPN is off
    await js(`window.nyx.vpn.disconnect()`).catch(() => {});
    console.log('REPORT ' + JSON.stringify({ errors: R.errors, fatal: R.fatal }, null, 1));
    setTimeout(() => app.quit(), 1500);
  });
});
