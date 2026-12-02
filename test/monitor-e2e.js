'use strict';
// E2E for the Connection Monitor. Simulates an "incoming call" by connecting this PC to its own
// LAN address on Windows' already-open port 445 (no new listener, no firewall prompt).
const { app } = require('electron');
const fs = require('fs');
const os = require('os');
const path = require('path');
const netNode = require('net');
const out = process.argv[process.argv.length - 1];
process.env.CRB_TEST = '1';
app.setPath('userData', fs.mkdtempSync(path.join(os.tmpdir(), 'crb-mon-')));
require('../main.js');
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const lanIp = Object.values(os.networkInterfaces()).flat().find((a) => a && a.family === 'IPv4' && !a.internal && /^(192\.168|10\.|172\.(1[6-9]|2\d|3[01]))/.test(a.address));

app.on('browser-window-created', (_e, win) => {
  const errors = [];
  win.webContents.on('console-message', (e) => { if (e.level === 'error' || e.level === 3) errors.push(String(e.message).slice(0, 200)); });
  win.webContents.once('did-finish-load', async () => {
    const js = (c) => win.webContents.executeJavaScript(c);
    const shot = async (n) => fs.writeFileSync(path.join(out, n), (await win.webContents.capturePage()).toPNG());
    const until = async (c, ms) => { const end = Date.now() + ms; while (Date.now() < end) { try { if (await js(c)) return true; } catch (e) { /* retry */ } await wait(400); } return false; };
    const R = { lanIp: lanIp && lanIp.address };
    try {
      await wait(1000);
      await js(`document.querySelector('#sidebar [data-tool=monitor]').click()`);
      await until(`document.querySelectorAll('.panel.active tbody tr').length > 5`, 15000);
      R.stats = await js(`[...document.querySelectorAll('.panel.active .stat')].map(s => s.innerText.replace(/\\n/g, ': '))`);
      await wait(4000); // let IP lookups fill in
      R.liveSample = await js(`[...document.querySelectorAll('.panel.active tbody tr')].slice(0, 4).map(r => r.innerText.replace(/\\t/g, ' | '))`);
      await shot('m1-live.png');

      // simulate an incoming call
      await js(`[...document.querySelectorAll('.panel.active .seg button')].find(b => b.textContent === 'Incoming calls').click()`);
      const sock = netNode.connect(445, lanIp.address);
      await new Promise((r) => sock.once('connect', r));
      R.alertToast = await until(`/Incoming connection from/.test(document.getElementById('toast').textContent)`, 10000)
        ? await js(`document.getElementById('toast').textContent`) : null;
      await until(`document.querySelectorAll('.panel.active tbody tr').length > 0`, 8000);
      R.callsLog = await js(`[...document.querySelectorAll('.panel.active tbody tr')].map(r => r.innerText.replace(/\\t/g, ' | '))`);
      await shot('m2-calls.png');
      sock.destroy();

      // click the call -> detail view
      await js(`document.querySelector('.panel.active tbody tr').click()`);
      await until(`/Everything about/.test(document.querySelector('.panel.active').innerText)`, 10000);
      R.detail = (await js(`[...document.querySelectorAll('.panel.active .cyber-card')].pop().innerText`)).replace(/\n/g, ' | ').slice(0, 400);
      await shot('m3-detail.png');

      // open doors
      await js(`[...document.querySelectorAll('.panel.active .seg button')].find(b => b.textContent === 'Open doors').click()`);
      await wait(800);
      R.doors = await js(`[...document.querySelectorAll('.panel.active tbody tr')].slice(0, 6).map(r => r.innerText.replace(/\\t/g, ' | '))`);
      await shot('m4-doors.png');

      // capture tab renders (actual capture needs the user's admin "Yes")
      await js(`[...document.querySelectorAll('.panel.active .seg button')].find(b => b.textContent === 'Packet capture').click()`);
      await wait(600);
      R.captureTab = (await js(`document.querySelector('.panel.active .results').innerText`)).slice(0, 160).replace(/\n/g, ' ');
      await shot('m5-capture.png');

      // My data panel for this tool
      await js(`document.getElementById('exposure-btn').click()`);
      await until(`[...document.querySelectorAll('#drawer .dtitle')].some(t => /Who is connected/i.test(t.textContent))`, 20000);
      R.drawer = (await js(`document.getElementById('drawer-body').innerText`)).slice(0, 300).replace(/\n/g, ' | ');
    } catch (e) { R.fatal = String(e.stack || e).slice(0, 500); }
    R.errors = errors;
    console.log('REPORT ' + JSON.stringify(R, null, 1));
    setTimeout(() => app.quit(), 500);
  });
});
