'use strict';
// Smoke test for the Help centre + the 12 new offline tools. Boots the real app, drives each tool,
// asserts its output, and records any renderer console error.
const { app } = require('electron');
const fs = require('fs'); const os = require('os'); const path = require('path');
const out = process.argv[process.argv.length - 1];
app.setPath('userData', fs.mkdtempSync(path.join(os.tmpdir(), 'crb-kit-')));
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
    const setVal = (sel, v, evt = 'input') => js(`(()=>{const el=document.querySelector(${JSON.stringify(sel)});el.value=${JSON.stringify(v)};el.dispatchEvent(new Event(${JSON.stringify(evt)}));})()`);
    const txt = (sel) => js(`(document.querySelector(${JSON.stringify(sel)})||{}).innerText||''`);
    const C = report.checks;
    try {
      await wait(900);
      C.registered = await js(`window.NyxTools.map(t=>t.id)`);
      C.sideTools = await js(`document.querySelectorAll('#side-tools .side-btn').length`);

      // Help centre
      await js(`document.getElementById('help-btn').click()`); await wait(400);
      C.helpCards = await js(`document.querySelectorAll('.panel.active .card').length`);
      await js(`document.querySelector('.panel.active .card').click()`); await wait(200);
      C.helpDetailHasSections = await js(`[...document.querySelectorAll('.panel.active .help-sec h2')].map(h=>h.textContent)`);
      await shot('k1-help.png');

      // pwgen
      await open('pwgen'); await wait(300);
      C.pwgenLen = await js(`document.querySelector('.panel.active .gen input').value.length`);
      await js(`[...document.querySelectorAll('.panel.active button')].find(b=>b.textContent.includes('New password')).click()`);
      C.pwgenNonEmpty = await js(`document.querySelector('.panel.active .gen input').value.length>0`);

      // passphrase
      await open('passphrase'); await wait(300);
      C.passphrase = await js(`document.querySelector('.panel.active .gen input').value`);

      // pwcheck
      await open('pwcheck'); await wait(200);
      await setVal('.panel.active input.mono', 'password');
      C.pwcheckWeak = await txt('.panel.active .json-status, .panel.active div[style*="font-weight"]');
      await setVal('.panel.active input.mono', 'Tr0ub4dour&3Xq!zLmn');
      C.pwcheckStrong = await js(`document.querySelector('.panel.active .help-list').innerText`);

      // totp — compare UI code to Kit.totp for a fixed secret
      await open('totp'); await wait(200);
      await setVal('.panel.active input.mono', 'JBSWY3DPEHPK3PXP');
      await js(`[...document.querySelectorAll('.panel.active button')].find(b=>b.textContent==='+ Add').click()`); await wait(300);
      C.totpUi = await js(`document.querySelector('.panel.active .otp-code').textContent.replace(/\\s/g,'')`);
      C.totpLib = await js(`window.Kit.totp('JBSWY3DPEHPK3PXP')`);
      await shot('k2-totp.png');

      // uuid
      await open('uuid'); await wait(200);
      await js(`[...document.querySelectorAll('.panel.active button')].find(b=>b.textContent.includes('Generate')).click()`);
      C.uuid = await js(`document.querySelector('.panel.active textarea').value`);
      C.uuidValid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(C.uuid);

      // json
      await open('json'); await wait(200);
      await setVal('.panel.active textarea', '{"a":1,"b":[2,3]}');
      await js(`[...document.querySelectorAll('.panel.active button')].find(b=>b.textContent.includes('Format')).click()`);
      C.jsonOut = await js(`document.querySelectorAll('.panel.active textarea')[1].value`);
      await setVal('.panel.active textarea', '{bad json}');
      C.jsonErr = await txt('.panel.active .json-status');

      // regex
      await open('regex'); await wait(200);
      await setVal('.panel.active input.mono', '\\d+');
      await setVal('.panel.active textarea', 'a1 b22 c333');
      C.regexStatus = await txt('.panel.active .json-status');
      C.regexMarks = await js(`document.querySelectorAll('.panel.active .regex-hl mark').length`);

      // diff
      await open('diff'); await wait(200);
      await setVal('.panel.active .grid2 textarea:nth-of-type(1)', 'line1\\nline2\\nline3');
      await js(`(()=>{const t=document.querySelectorAll('.panel.active .grid2 textarea');t[1].value='line1\\nCHANGED\\nline3';t[1].dispatchEvent(new Event('input'));})()`);
      await wait(250);
      C.diffStatus = await txt('.panel.active .json-status');
      C.diffAdds = await js(`document.querySelectorAll('.panel.active .diff-line.add').length`);
      await shot('k3-diff.png');

      // time
      await open('time'); await wait(200);
      await setVal('.panel.active input.mono', '1700000000');
      C.time = await js(`document.querySelector('.panel.active .kv').innerText`);

      // unicode
      await open('unicode'); await wait(200);
      await setVal('.panel.active textarea', 'pаypal.com');
      C.unicode = await txt('.panel.active .json-status');

      // eml
      await open('eml'); await wait(200);
      const raw = ['Return-Path: <x@mailer.net>', 'Received: from a.test by b.test; Tue, 02 Dec 2026 10:00:00 -0800', 'Authentication-Results: mx; spf=fail; dkim=pass; dmarc=fail', 'From: Support <support@paypal.com>', 'Subject: Hi', '', 'body'].join('\n');
      await setVal('.panel.active textarea', raw);
      await wait(250);
      C.emlStatus = await txt('.panel.active .json-status');
      C.emlBadges = await js(`[...document.querySelectorAll('.panel.active .cbadge')].map(b=>b.textContent)`);
      await shot('k4-eml.png');

      // steg — verify the codec works end to end inside the renderer on real ImageData
      await open('steg'); await wait(200);
      C.stegRoundTrip = await js(`(()=>{const c=document.createElement('canvas');c.width=60;c.height=60;const ctx=c.getContext('2d');ctx.fillStyle='#8899aa';ctx.fillRect(0,0,60,60);const d=ctx.getImageData(0,0,60,60);const copy=new ImageData(new Uint8ClampedArray(d.data),60,60);window.Kit.stegEmbed(copy.data,window.Kit.toBytes('hello CrbHub'));return window.Kit.stegExtract(copy.data);})()`);
      await shot('k5-steg.png');
    } catch (e) { report.fatal = String(e && e.stack || e).slice(0, 600); }
    console.log(JSON.stringify(report, null, 1));
    app.quit();
  });
});
