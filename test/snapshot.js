'use strict';
// End-to-end smoke test: boots the real app with a throwaway data folder, drives the new cyber
// tools and the rebrand, saves screenshots, prints a JSON report.
const { app } = require('electron');
const fs = require('fs');
const os = require('os');
const path = require('path');
const out = process.argv[process.argv.length - 1];
app.setPath('userData', fs.mkdtempSync(path.join(os.tmpdir(), 'crb-test-')));
require('../main.js');

const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const report = { errors: [] };

app.on('browser-window-created', (_e, win) => {
  win.webContents.on('console-message', (e) => { if (e.level === 'error' || e.level === 3) report.errors.push(String(e.message).slice(0, 200)); });
  win.webContents.once('did-finish-load', async () => {
    const shot = async (name) => fs.writeFileSync(path.join(out, name), (await win.webContents.capturePage()).toPNG());
    const js = (code) => win.webContents.executeJavaScript(code);
    const until = async (code, ms) => { const end = Date.now() + ms; while (Date.now() < end) { try { if (await js(code)) return true; } catch (e) {} await wait(400); } return false; };
    const auth = () => js(`(() => { const b = document.querySelector('.panel.active .authrow input'); if (b && !b.checked) b.click(); })()`);
    const openTool = (id) => js(`document.querySelector('[data-tool=${id}]').click()`);
    const typeTarget = (v) => js(`(() => { const i = document.querySelector('.panel.active .tool-controls .field'); i.value = ${JSON.stringify(v)}; })()`);
    const clickRun = () => js(`[...document.querySelectorAll('.panel.active button')].find(b=>b.textContent.includes('Run')).click()`);
    const runRecon = async (id, target, wait1, probe) => {
      await openTool(id); await wait(500); await typeTarget(target); await auth(); await clickRun();
      await until(probe, wait1);
      return js(`document.querySelector('.panel.active .results').innerText.slice(0, 700)`);
    };
    try {
      await wait(900);
      report.title = await js(`document.querySelector('#brand').innerText`);
      report.sideTools = await js(`document.querySelectorAll('#side-tools .side-btn').length`);
      await shot('1-home.png');

      report.dns = await runRecon('dns', 'example.com', 15000, `/A record/.test(document.querySelector('.panel.active .results').innerText)`);
      await shot('2-dns.png');
      report.tls = await runRecon('tls', 'badssl.com', 15000, `/Expires/.test(document.querySelector('.panel.active .results').innerText)`);
      await shot('3-tls.png');
      report.http = await runRecon('http', 'https://example.com', 15000, `/grade|Grade|Status/.test(document.querySelector('.panel.active .results').innerText)`);
      report.scan = await runRecon('scan', 'scanme.nmap.org', 40000, `/Open ports|No open/.test(document.querySelector('.panel.active .results').innerText)`);
      await shot('4-scan.png');
      report.whois = await runRecon('whois', 'example.com', 20000, `/Summary|Full WHOIS/.test(document.querySelector('.panel.active .results').innerText)`);

      // encoder (offline, no auth)
      await openTool('encoder'); await wait(400);
      await js(`(() => { const i = document.querySelector('.panel.active textarea'); i.value = 'CrbHub rocks'; i.dispatchEvent(new Event('input')); })()`);
      report.encoder = await js(`document.querySelectorAll('.panel.active textarea')[1].value`);
      // hash (offline)
      await openTool('hash'); await wait(400);
      await js(`(() => { const i = document.querySelector('.panel.active textarea'); i.value = 'abc'; i.dispatchEvent(new Event('input')); })()`);
      await until(`document.querySelector('.panel.active .hashrow input')`, 4000);
      report.hashSha256 = await js(`[...document.querySelectorAll('.panel.active .hashrow')].map(r=>r.querySelector('.halgo').textContent+'='+r.querySelector('input').value).find(x=>x.startsWith('SHA256'))`);
      await shot('5-hash.png');

      // My data drawer in browser (WebRTC test)
      await openTool('browser'); await wait(6000);
      await js(`document.querySelector('webview').loadURL('https://example.com')`).catch(() => {});
      await wait(7000);
      await js(`document.getElementById('exposure-btn').click()`);
      await until(`[...document.querySelectorAll('#drawer .dtitle')].some(t=>/WebRTC/.test(t.textContent))`, 20000);
      report.drawer = await js(`[...document.querySelectorAll('#drawer .dtitle')].map(t=>t.textContent)`);
      await shot('6-browser-data.png');

      // Panic
      report.beforePanic = await win.webContents.executeJavaScript(`window.nyx.store.info('vault')`).then(i => i.unlocked).catch(() => null);
      await win.webContents.executeJavaScript(`window.nyx.panic()`);
      await wait(1500);
      report.panicOk = true;
    } catch (e) {
      report.fatal = String(e && e.stack || e).slice(0, 500);
    }
    console.log(JSON.stringify(report, null, 1));
    app.quit();
  });
});
