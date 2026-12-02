'use strict';
// Dev-only: traces the webview events when the kill switch blocks a page.
const { app } = require('electron');
const fs = require('fs');
const os = require('os');
const path = require('path');
app.setPath('userData', fs.mkdtempSync(path.join(os.tmpdir(), 'crb-ks-')));
require('../main.js');
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
app.on('browser-window-created', (_e, win) => {
  win.webContents.on('console-message', (e) => console.log('RENDERER', e.message));
  win.webContents.once('did-finish-load', async () => {
    const js = (c) => win.webContents.executeJavaScript(c);
    await wait(800);
    await js(`window.nyx.settings.set('killSwitch', true)`);
    await js(`document.querySelector('#sidebar [data-tool=browser]').click()`);
    await wait(300);
    await js(`(() => { const wv = document.querySelector('.panel.active webview'); window.__ev = [];
      ['did-fail-load','did-navigate','did-start-navigation','did-finish-load','did-stop-loading'].forEach(ev => wv.addEventListener(ev, e => window.__ev.push([ev, e.errorCode, e.errorDescription, e.url || e.validatedURL, e.isMainFrame, e.httpResponseCode].join(' | ')))); })()`);
    await wait(6000);
    await js(`document.querySelector('.panel.active webview').loadURL('https://example.com').catch(()=>{})`);
    await wait(5000);
    console.log(JSON.stringify(await js(`window.__ev`), null, 1));
    console.log('errorpage open:', await js(`!!document.querySelector('.panel.active .errorpage.open')`));
    console.log('errorpage text:', await js(`document.querySelector('.panel.active .errorpage').innerText`));
    const outDir = process.argv[process.argv.length - 1];
    if (fs.existsSync(outDir)) {
      for (const id of await js(`window.NyxTools.map(t => t.id)`)) { await js(`document.querySelector('#sidebar [data-tool=${id}]').click()`); await wait(250); }
      await js(`document.querySelector('#sidebar [data-tool=browser]').click()`);
      await wait(4000);
      fs.writeFileSync(path.join(outDir, 'ks-many-tabs.png'), (await win.webContents.capturePage()).toPNG());
      await js(`document.querySelector('#sidebar [data-tool=vpn]').click()`);
      await wait(4000);
      fs.writeFileSync(path.join(outDir, 'vpn-plain.png'), (await win.webContents.capturePage()).toPNG());
    }
    await js(`window.nyx.settings.set('killSwitch', false)`);
    app.quit();
  });
});
