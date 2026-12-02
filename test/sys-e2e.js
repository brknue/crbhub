'use strict';
// Smoke test for the 8 system/file tools. Boots the app, opens each tool (catching console errors),
// and runs the SAFE read-only backends live (audit, drive list, LAN scan, hosts status).
// It never wipes a drive or edits the hosts file (those need admin + are destructive).
const { app } = require('electron');
const fs = require('fs'); const os = require('os'); const path = require('path');
const out = process.argv[process.argv.length - 1];
app.setPath('userData', fs.mkdtempSync(path.join(os.tmpdir(), 'crb-sys-')));
process.env.CRB_TEST = '1';
require('../main.js');
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const report = { errors: [], checks: {} };

app.on('browser-window-created', (_e, win) => {
  win.webContents.on('console-message', (e) => { if (e.level === 'error' || e.level === 3) report.errors.push(String(e.message).slice(0, 200)); });
  win.webContents.once('did-finish-load', async () => {
    const js = (code) => win.webContents.executeJavaScript(code);
    const shot = async (name) => fs.writeFileSync(path.join(out, name), (await win.webContents.capturePage()).toPNG());
    const open = (id) => js(`document.querySelector('[data-tool=${id}]').click()`);
    const until = async (code, ms) => { const end = Date.now() + ms; while (Date.now() < end) { try { if (await js(code)) return true; } catch (e) {} await wait(400); } return false; };
    const C = report.checks;
    try {
      await wait(900);
      C.registered = await js(`['checksum','filecrypt','exif','clip','lan','audit','wipe','block'].filter(id=>window.NyxTools.some(t=>t.id===id))`);
      C.totalTools = await js(`window.NyxTools.length`);

      // open each tool and confirm it renders a heading
      C.open = {};
      for (const id of ['checksum', 'filecrypt', 'exif', 'clip', 'lan', 'audit', 'wipe', 'block']) {
        await open(id); await wait(500);
        C.open[id] = await js(`!!document.querySelector('.panel.active h1')`);
      }

      // audit auto-runs on open
      await open('audit'); await until(`document.querySelector('.panel.active .stat')`, 30000);
      C.auditChecks = await js(`document.querySelectorAll('.panel.active .cyber-card').length`);
      C.auditText = await js(`document.querySelector('.panel.active .results') ? document.querySelector('.panel.active .results').innerText.slice(0,260) : ''`);
      await shot('s1-audit.png');

      // drives list (read-only)
      C.drives = await js(`window.nyx.sys.drives().then(d=>d.map(x=>x.letter+' '+x.sizeGB+'GB')).catch(e=>'ERR '+e.message)`);

      // hosts status (read-only, no admin)
      C.hosts = await js(`window.nyx.hosts.status().catch(e=>'ERR '+e.message)`);

      // wipe tool shows its drive table / message
      await open('wipe'); await wait(800);
      C.wipeRendered = await js(`document.querySelector('.panel.active .warnbox')?true:false`);
      await shot('s2-wipe.png');

      // block tool rendered
      await open('block'); await wait(600);
      C.blockStatus = await js(`document.querySelector('.panel.active .json-status')?.innerText||''`);

      // LAN scan live (read-only) — allow up to 40s
      await open('lan'); await wait(300);
      C.lan = await js(`window.nyx.sys.lan().then(r=>({subnet:r.subnet,count:r.count,sample:r.devices.slice(0,3).map(d=>d.ip)})).catch(e=>'ERR '+e.message)`);
      await shot('s3-lan.png');
    } catch (e) { report.fatal = String(e && e.stack || e).slice(0, 600); }
    console.log(JSON.stringify(report, null, 1));
    app.quit();
  });
});
