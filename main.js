'use strict';
// CrbHub main process: owns the window, the private browsing session and all tools.
// Security model: every renderer is sandboxed, has no Node access, and can only talk to
// this process through the small, validated IPC surface defined below.

const { app, BrowserWindow, session, ipcMain, shell, dialog, clipboard, webContents, Notification, Tray, Menu } = require('electron');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const settings = require('./src/settings');
const privacy = require('./src/privacy');
const vpn = require('./src/vpn');
const proxy = require('./src/proxy');
const route = require('./src/route');
const exposure = require('./src/exposure');
const speed = require('./src/speed');
const shredder = require('./src/shred');
const net = require('./src/nettools');
const connmon = require('./src/connmon');
const capture = require('./src/capture');
const fileops = require('./src/fileops');
const sysinfo = require('./src/sysinfo');
const danger = require('./src/danger');
const { SecureStore } = require('./src/store');

// Serialise heavy recon jobs so the app can't be turned into a flooding tool:
// one active job per category, and a short cooldown between them.
const jobGate = { active: new Set(), last: 0 };
async function gated(kind, fn) {
  if (jobGate.active.has(kind)) throw new Error('A ' + kind + ' job is already running — wait for it to finish');
  const wait = 400 - (Date.now() - jobGate.last);
  if (wait > 0) await new Promise((r) => setTimeout(r, wait));
  jobGate.active.add(kind);
  try { return await fn(); } finally { jobGate.active.delete(kind); jobGate.last = Date.now(); }
}

const BROWSE_PARTITION = 'nyx-private'; // no "persist:" prefix => lives only in RAM, gone on exit
const ALLOWED_EXTERNAL = new Set([
  'https://openvpn.net/community-downloads/',
  'https://www.torproject.org/download/',
  'https://www.vpngate.net/en/about_overview.aspx',
  'https://protonvpn.com/free-vpn',
  'https://haveibeenpwned.com/Passwords',
]);

app.enableSandbox();
app.setAppUserModelId('CrbHub');
app.commandLine.appendSwitch('disable-background-networking');
app.commandLine.appendSwitch('disable-domain-reliability');
app.commandLine.appendSwitch('disable-component-update');
app.commandLine.appendSwitch('disable-breakpad');
app.commandLine.appendSwitch('force-webrtc-ip-handling-policy', 'disable_non_proxied_udp');

if (!app.requestSingleInstanceLock()) {
  app.quit();
}

let mainWindow = null;
let browseSession = null;
let stores = {};
let shredQueue = new Map(); // token -> [paths] chosen with the native picker

function send(channel, data) {
  if (mainWindow && !mainWindow.isDestroyed()) mainWindow.webContents.send(channel, data);
}

function isTrustedSender(event) {
  return (
    mainWindow &&
    event.sender === mainWindow.webContents &&
    event.senderFrame &&
    event.senderFrame.url.startsWith('file://')
  );
}

function handle(channel, fn) {
  ipcMain.handle(channel, async (event, ...args) => {
    if (!isTrustedSender(event)) throw new Error('Blocked untrusted IPC sender');
    return fn(...args);
  });
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1400,
    height: 880,
    minWidth: 960,
    minHeight: 620,
    backgroundColor: '#0b0b0b',
    title: 'CrbHub',
    icon: path.join(__dirname, 'build', 'icon.ico'),
    titleBarStyle: 'hidden',
    titleBarOverlay: { color: '#0b0b0b', symbolColor: '#e9e9e9', height: 42 },
    show: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webviewTag: true,
      spellcheck: false,
      devTools: !app.isPackaged,
    },
  });
  mainWindow.once('ready-to-show', () => mainWindow.show());
  // Closing with the VPN on: let the user choose instead of silently leaving it running.
  let closingDecided = false;
  mainWindow.on('close', (e) => {
    if (!quitting && tray && settings.raw().closeToTray && !process.env.CRB_TEST) { e.preventDefault(); mainWindow.hide(); return; }
    if (closingDecided || !vpn.isConnected() || process.env.CRB_TEST) return;
    const choice = dialog.showMessageBoxSync(mainWindow, {
      type: 'question',
      title: 'CrbHub',
      message: 'Your VPN is still connected.',
      detail: 'Keep it on: your whole PC stays protected after CrbHub closes (CrbHub picks it up again next time).\nDisconnect: back to your normal connection.',
      buttons: ['Keep VPN on and close', 'Disconnect and close', 'Cancel'],
      defaultId: 0,
      cancelId: 2,
      noLink: true,
    });
    if (choice === 2) { e.preventDefault(); return; }
    if (choice === 1) {
      e.preventDefault();
      closingDecided = true;
      vpn.disconnect().finally(() => { if (mainWindow) mainWindow.close(); });
    }
  });
  mainWindow.loadFile(path.join(__dirname, 'renderer', 'index.html'));
  mainWindow.on('closed', () => (mainWindow = null));
}

app.on('web-contents-created', (_e, contents) => {
  contents.on('will-attach-webview', (event, webPreferences, params) => {
    delete webPreferences.preload;
    webPreferences.nodeIntegration = false;
    webPreferences.nodeIntegrationInSubFrames = false;
    webPreferences.contextIsolation = true;
    webPreferences.sandbox = true;
    webPreferences.spellcheck = false;
    webPreferences.webSecurity = true;
    webPreferences.allowRunningInsecureContent = false;
    webPreferences.partition = BROWSE_PARTITION;
    params.partition = BROWSE_PARTITION;
    if (!/^(https?:\/\/|about:blank$)/i.test(params.src || '')) event.preventDefault();
  });

  if (contents.getType() === 'webview') {
    contents.setWebRTCIPHandlingPolicy('disable_non_proxied_udp');
    contents.setWindowOpenHandler(({ url }) => {
      if (/^https?:\/\//i.test(url)) send('browser:open-tab', url);
      return { action: 'deny' };
    });
    contents.on('will-navigate', (e, url) => {
      if (!/^https?:\/\//i.test(url)) e.preventDefault();
    });
    contents.on('dom-ready', () => privacy.onPageReady(contents));
    // Browser shortcuts work even while the page has focus.
    contents.on('before-input-event', (e, input) => {
      if (input.type !== 'keyDown' || !(input.control || input.meta)) return;
      const k = input.key.toLowerCase();
      if (['f', 't', 'w', 'l', 'r', 'tab', '=', '+', '-', '0'].includes(k)) {
        e.preventDefault();
        send('browser:shortcut', { wcId: contents.id, key: k, shift: input.shift });
      }
    });
  } else {
    contents.on('will-navigate', (e) => e.preventDefault());
    contents.setWindowOpenHandler(() => ({ action: 'deny' }));
  }
});

app.on('second-instance', () => {
  if (mainWindow) {
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.focus();
  }
});

app.whenReady().then(() => {
  const dataDir = app.getPath('userData');
  settings.load(dataDir);

  app.configureHostResolver({
    secureDnsMode: 'secure',
    secureDnsServers: ['https://dns.quad9.net/dns-query'],
  });

  session.defaultSession.setPermissionRequestHandler((_wc, _p, cb) => cb(false));
  session.defaultSession.setPermissionCheckHandler(() => false);

  browseSession = session.fromPartition(BROWSE_PARTITION);
  privacy.harden(browseSession, (wcId, total) => send('privacy:blocked', { wcId, total }), () => vpn.isProtected());
  privacy.setMainBlockedHandler((wcId, url, reason) => send('browser:main-blocked', { wcId, url, reason }));

  // Fingerprint-shield preload asks (synchronously) whether it's enabled. Only browser pages may ask.
  ipcMain.on('fp:enabled', (e) => {
    e.returnValue = e.sender.session === browseSession ? settings.raw().fingerprintShield : false;
  });

  vpn.setNotifier(() => send('vpn:changed', null));
  route.onChange(() => send('vpn:changed', null));
  setInterval(() => { vpn.status().catch(() => {}); }, 10000); // keeps kill-switch tunnel state fresh
  setInterval(() => { vpn.proxyHealthCheck(browseSession, (msg) => send('app:notice', msg)).catch(() => {}); }, 30000);

  const autoLock = (name) => () => send('store:locked', name);
  stores = {
    vault: new SecureStore(dataDir, 'vault', { entries: [] }, autoLock('vault')),
    notes: new SecureStore(dataDir, 'notes', { notes: [] }, autoLock('notes')),
  };
  const store = (name) => {
    if (!stores[name]) throw new Error('Unknown store');
    return stores[name];
  };

  // ---- settings / privacy ----
  handle('settings:get', () => settings.get());
  handle('settings:set', (key, value) => settings.set(String(key), value));
  handle('privacy:clear', () => privacy.clearAll(browseSession));
  handle('privacy:allow-http', (host) => privacy.allowHttp(String(host)));
  handle('privacy:site-report', (wcId, url) => {
    const wc = webContents.fromId(Number(wcId));
    if (!wc || wc.session !== browseSession) throw new Error('Not a browser tab');
    return privacy.siteReport(browseSession, wc.id, String(url || wc.getURL()));
  });

  // ---- VPN / proxy / Tor ----
  handle('vpn:status', () => vpn.status());
  handle('vpn:list', (force) => vpn.listServers(browseSession, !!force));
  handle('vpn:connect', (id) => vpn.connect(String(id)));
  handle('vpn:disconnect', () => vpn.disconnect());
  handle('vpn:set-tor', (on) => vpn.setTor(browseSession, !!on));
  handle('vpn:check-ip', () => vpn.checkIp(browseSession));
  handle('vpn:import', async () => {
    const r = await dialog.showOpenDialog(mainWindow, {
      title: 'Import OpenVPN config', properties: ['openFile', 'multiSelections'],
      filters: [{ name: 'OpenVPN config', extensions: ['ovpn', 'conf'] }],
    });
    if (r.canceled) return [];
    return r.filePaths.map((p) => {
      try { return vpn.importConfig(p); } catch (e) { return { error: `${path.basename(p)}: ${e.message}` }; }
    });
  });
  handle('vpn:rotation', (opts) => vpn.setRotation(opts || {}, browseSession));
  handle('vpn:rotate-now', () => vpn.rotateNow());
  handle('proxy:find', (type) =>
    proxy.findWorking(browseSession, { type: type === 'http' ? 'http' : 'socks5' }, (p) => send('proxy:progress', p)));
  handle('proxy:list', () => proxy.list());
  handle('proxy:use', (url) => vpn.useProxy(browseSession, url ? String(url) : null));
  handle('proxy:custom', async (url) => {
    const rule = route.validProxy(url);
    if (!rule) throw new Error('Use the form socks5://host:port or http://host:port');
    const test = await proxy.probe(99, rule, 10000);
    if (!test) throw new Error('That proxy did not respond');
    await vpn.useProxy(browseSession, rule);
    return test;
  });

  // ---- exposure panel ----
  handle('exposure:network', () => exposure.network(browseSession));

  // ---- secure stores (vault, notes) ----
  handle('store:info', (name) => store(name).info());
  handle('store:create', (name, pw) => store(name).create(String(pw)));
  handle('store:unlock', (name, pw) => store(name).unlock(String(pw)));
  handle('store:save', (name, data) => store(name).save(JSON.parse(JSON.stringify(data))));
  handle('store:lock', (name) => store(name).lock());

  // ---- clipboard with auto-clear ----
  handle('clip:copy', (text, seconds) => {
    const value = String(text);
    clipboard.writeText(value);
    const ms = Math.max(5, Math.min(120, Number(seconds) || 20)) * 1000;
    setTimeout(() => { if (clipboard.readText() === value) clipboard.clear(); }, ms);
    return true;
  });

  // ---- breach check (k-anonymity: only the first 5 chars of the SHA-1 hash leave your PC) ----
  handle('breach:check', async (password) => {
    const sha = crypto.createHash('sha1').update(String(password)).digest('hex').toUpperCase();
    const r = await browseSession.fetch(`https://api.pwnedpasswords.com/range/${sha.slice(0, 5)}`, {
      headers: { 'Add-Padding': 'true' }, cache: 'no-store',
    });
    if (!r.ok) throw new Error(`Breach service unavailable (${r.status})`);
    const line = (await r.text()).split(/\r?\n/).find((l) => l.startsWith(sha.slice(5)));
    return { count: line ? Number(line.split(':')[1]) || 0 : 0 };
  });

  // ---- shredder ----
  handle('shred:pick', async (kind) => {
    const r = await dialog.showOpenDialog(mainWindow, {
      title: kind === 'folder' ? 'Choose folders to shred' : 'Choose files to shred',
      properties: [kind === 'folder' ? 'openDirectory' : 'openFile', 'multiSelections'],
    });
    if (r.canceled || !r.filePaths.length) return null;
    const bad = r.filePaths.filter(shredder.isProtected);
    if (bad.length) throw new Error(`Protected location, refusing: ${bad[0]}`);
    const token = crypto.randomBytes(16).toString('hex');
    shredQueue.set(token, r.filePaths);
    return { token, paths: r.filePaths };
  });
  handle('shred:run', async (token, passes) => {
    const paths = shredQueue.get(String(token));
    if (!paths) throw new Error('Nothing selected');
    shredQueue.delete(String(token));
    return shredder.shred(paths, passes, (fraction, file) => send('shred:progress', { fraction, file }));
  });

  // ---- speed test ----
  handle('speed:run', () => speed.run(browseSession, (p) => send('speed:progress', p)));

  // ---- network / security recon tools (read-only; the UI confirms authorisation) ----
  handle('net:portscan', (opts) => gated('port scan', () => net.portScan(opts || {}, (p) => send('net:progress', { job: 'portscan', ...p }))));
  handle('net:ping', (host, count) => gated('ping', () => net.ping(host, count)));
  handle('net:traceroute', (host) => gated('traceroute', () => net.traceroute(host, (hop) => send('net:progress', { job: 'traceroute', hop }))));
  handle('net:dns', (host) => net.dnsLookup(host));
  handle('net:whois', (q) => gated('whois', () => net.whois(q)));
  handle('net:http', (url) => net.httpInspect(url));
  handle('net:tls', (host, port) => net.tlsInspect(host, port));
  handle('net:subdomains', (domain) => gated('subdomain scan', () => net.subdomains(domain, (p) => send('net:progress', { job: 'subdomains', ...p }))));
  handle('net:hash', (text) => net.hashAll(String(text)));
  handle('net:identify', (hash) => net.identifyHash(hash));

  // ---- connection monitor (live, no admin) ----
  const captureDir = path.join(dataDir, 'captures');
  handle('conn:start', () => connmon.start({
    update: (snap) => send('conn:update', snap),
    incoming: (call) => {
      send('conn:incoming', call);
      // like a phone call: a Windows notification when CrbHub isn't the window you're looking at
      if (mainWindow && !mainWindow.isFocused() && Notification.isSupported()) {
        const n = new Notification({
          title: `Incoming connection from ${call.ip}`,
          body: `${call.scope === 'internet' ? 'From the internet' : 'From your local network'} → your port ${call.lport}, answered by ${call.process}. Click to see who it is.`,
          silent: false,
        });
        n.on('click', () => { if (mainWindow) { if (mainWindow.isMinimized()) mainWindow.restore(); mainWindow.show(); mainWindow.focus(); send('app:open-tool', 'monitor'); } });
        n.show();
      }
    },
  }));
  handle('conn:stop', () => connmon.stop());
  handle('conn:enrich', (ip) => connmon.enrich(browseSession, String(ip)));

  // ---- packet capture (Windows Packet Monitor, one admin prompt per capture) ----
  handle('cap:run', (seconds) => capture.capture(captureDir, Number(seconds), (p) => send('cap:progress', p)));
  handle('cap:packets', (id, opts) => capture.packetPage(String(id), opts || {}));
  handle('cap:delete-all', () => capture.deleteAll(captureDir));
  handle('cap:show-file', (file) => {
    const resolved = path.resolve(String(file));
    if (!resolved.startsWith(captureDir + path.sep) || !resolved.endsWith('.pcapng')) throw new Error('Not a CrbHub capture');
    shell.showItemInFolder(resolved);
    return true;
  });

  // ---- file tools: checksum, encrypt/decrypt, metadata strip ----
  const pickOne = async (title, filters) => {
    const r = await dialog.showOpenDialog(mainWindow, { title, properties: ['openFile'], filters });
    return r.canceled || !r.filePaths.length ? null : r.filePaths[0];
  };
  const pickSave = async (title, defaultPath, filters) => {
    const r = await dialog.showSaveDialog(mainWindow, { title, defaultPath, filters });
    return r.canceled || !r.filePath ? null : r.filePath;
  };
  handle('fop:hash', async () => {
    const f = await pickOne('Choose a file to checksum', []);
    if (!f) return null;
    return fileops.hashFile(f, (frac) => send('fop:progress', { frac }));
  });
  handle('fop:encrypt', async (password) => {
    const f = await pickOne('Choose a file to encrypt', []);
    if (!f) return null;
    const out = await pickSave('Save encrypted file as', f + '.crbenc', [{ name: 'CrbHub encrypted', extensions: ['crbenc'] }]);
    if (!out) return null;
    return fileops.encryptFile(f, String(password), out);
  });
  handle('fop:decrypt', async (password) => {
    const f = await pickOne('Choose a .crbenc file to decrypt', [{ name: 'CrbHub encrypted', extensions: ['crbenc'] }]);
    if (!f) return null;
    const suggested = f.endsWith('.crbenc') ? f.slice(0, -7) : f + '.decrypted';
    const out = await pickSave('Save decrypted file as', suggested, []);
    if (!out) return null;
    return fileops.decryptFile(f, String(password), out);
  });
  handle('fop:strip', async () => {
    const f = await pickOne('Choose a JPEG or PNG image', [{ name: 'Images', extensions: ['jpg', 'jpeg', 'png'] }]);
    if (!f) return null;
    const dot = f.lastIndexOf('.');
    const out = await pickSave('Save cleaned image as', (dot > 0 ? f.slice(0, dot) : f) + '-clean' + (dot > 0 ? f.slice(dot) : ''), [{ name: 'Images', extensions: ['jpg', 'jpeg', 'png'] }]);
    if (!out) return null;
    return fileops.stripFile(f, out);
  });

  // ---- clipboard shredder ----
  handle('clip:clear', () => {
    clipboard.writeText(crypto.randomBytes(24).toString('hex')); // overwrite first
    clipboard.clear();
    return true;
  });

  // ---- system inspection (read-only) ----
  handle('sys:drives', () => sysinfo.removableDrives());
  handle('sys:lan', () => gated('network scan', () => sysinfo.lanScan((p) => send('sys:lan-progress', p))));
  handle('sys:audit', () => auditAndRecord());
  handle('sys:audit-history', () => readAudits());
  handle('crimson:open', () => openCrimson());

  // ---- elevated actions (one admin prompt each) ----
  handle('danger:wipe', (letter, label) => danger.wipeDrive(String(letter), String(label || '')));
  handle('hosts:status', () => danger.hostsStatus());
  handle('hosts:enable', () => danger.hostsEnable());
  handle('hosts:disable', () => danger.hostsDisable());

  // ---- one-click panic: wipe browsing data, lock every vault, drop VPN/proxy/Tor ----
  handle('app:panic', async () => {
    for (const s of Object.values(stores)) s.lock();
    try { capture.deleteAll(captureDir); } catch { /* none */ }
    await Promise.allSettled([
      privacy.clearAll(browseSession),
      vpn.disconnect().catch(() => {}),
      vpn.useProxy(browseSession, null).catch(() => {}),
      vpn.setTor(browseSession, false).catch(() => {}),
      vpn.setRotation({ minutes: 0 }),
    ]);
    send('app:panic-done', null);
    return true;
  });

  handle('app:open-external', (url) => {
    if (ALLOWED_EXTERNAL.has(url)) return shell.openExternal(url);
    throw new Error('URL not allowed');
  });

  createWindow();
  makeTray();
  // weekly report card: re-check when the last audit is 7+ days old (read-only)
  setTimeout(async () => {
    if (!settings.raw().weeklyReport) return;
    const h = readAudits(), last = h[h.length - 1];
    if (last && Date.now() - last.at < 7 * 864e5) return;
    try {
      const r = await auditAndRecord();
      if (Notification.isSupported()) new Notification({ title: 'CrbHub privacy report: ' + r.report.grade + ' (' + r.report.pct + '%)', body: r.report.changes.length ? r.report.changes.length + ' change(s) since the last check. Open Security Audit for details.' : 'Nothing changed since the last check.' }).show();
    } catch { /* audit unavailable */ }
  }, 20000);
});

// ---- report card history (plain JSON: check names and ok/warn only, nothing personal) ----
function auditFile() { return path.join(app.getPath('userData'), 'audit-history.json'); }
function readAudits() { try { const h = JSON.parse(fs.readFileSync(auditFile(), 'utf8')); return Array.isArray(h) ? h : []; } catch { return []; } }
async function auditAndRecord() {
  const r = await sysinfo.securityAudit();
  const rec = sysinfo.recordAudit(readAudits(), r, Date.now());
  try { fs.writeFileSync(auditFile(), JSON.stringify(rec.history)); } catch { /* read-only profile */ }
  return { ...r, report: rec.report, history: rec.history.map((x) => ({ at: x.at, pct: x.pct, grade: x.grade })) };
}

// ---- Crimson: start the installed app, or its web version ----
function openCrimson() {
  const exe = path.join(process.env.LOCALAPPDATA || '', 'Programs', 'Crimson', 'Crimson.exe');
  if (process.env.LOCALAPPDATA && fs.existsSync(exe)) return shell.openPath(exe).then((err) => { if (err) throw new Error(err); return 'app'; });
  return shell.openExternal('https://brknue.github.io/apps/crimson/renderer/').then(() => 'web');
}

// ---- tray: CrbHub and Crimson in one place ----
let tray = null, quitting = false;
function showMain() { if (!mainWindow || mainWindow.isDestroyed()) createWindow(); else { mainWindow.show(); mainWindow.focus(); } }
function makeTray() {
  try { tray = new Tray(path.join(__dirname, 'build', 'icon.png')); } catch { return; }
  tray.setToolTip('CrbHub');
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: 'Open CrbHub', click: showMain },
    { label: 'Open Crimson', click: () => openCrimson().catch(() => {}) },
    { type: 'separator' },
    { label: 'Settings', click: () => { showMain(); send('app:open-tool', 'settings'); } },
    { label: 'Panic (wipe and disconnect)', click: () => { showMain(); send('tray:panic', null); } },
    { type: 'separator' },
    { label: 'Quit', click: () => { quitting = true; app.quit(); } },
  ]));
  tray.on('click', showMain);
}
app.on('before-quit', () => { quitting = true; });

app.on('before-quit', async () => {
  for (const s of Object.values(stores)) s.lock();
  if (browseSession) {
    await browseSession.clearStorageData().catch(() => {});
    await browseSession.clearCache().catch(() => {});
  }
});

app.on('window-all-closed', () => app.quit());
