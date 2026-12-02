'use strict';
// NyxHub VPN tools.
//  1. Free VPN servers from the public VPN Gate relay list (University of Tsukuba research project).
//  2. Your own .ovpn configs (e.g. Proton VPN free, Windscribe, your own server) via Import.
//  Every config is filtered through a strict allowlist (no scripts/plugins can ever run), hardened
//  against DNS/IPv6 leaks, and handed to the official OpenVPN client.
//  3. Tor mode + auto location rotation for VPN servers and proxies.

const fs = require('fs');
const os = require('os');
const path = require('path');
const netNode = require('net');
const { execFile, spawn } = require('child_process');
const route = require('./route');
const proxy = require('./proxy');

const PROFILE = 'CrbHub-VPN';
const LEGACY_PROFILES = ['NyxHub-VPN'];
const CONFIG_DIR = path.join(os.homedir(), 'OpenVPN', 'config');
const LOG_DIR = path.join(os.homedir(), 'OpenVPN', 'log');
const LIST_URL = 'https://www.vpngate.net/api/iphone/';
const CACHE_MS = 10 * 60 * 1000;

let cache = { at: 0, servers: [], configs: new Map() };
const imported = new Map(); // id -> { name, config }
let connectedId = null;
let tunnelUp = false;
let rotation = { minutes: 0, target: 'vpn', country: '', timer: null, nextAt: 0 };
let notify = () => {};

function setNotifier(fn) { notify = fn; }

// ---------- OpenVPN helpers ----------
function findOpenVpnGui() {
  const roots = [process.env.ProgramFiles, process.env['ProgramFiles(x86)'], 'C:\\Program Files'].filter(Boolean);
  for (const r of roots) {
    const p = path.join(r, 'OpenVPN', 'bin', 'openvpn-gui.exe');
    if (fs.existsSync(p)) return p;
  }
  return null;
}

function run(file, args, timeout = 15000) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout }, (err, stdout) => resolve({ err, stdout: stdout || '' }));
  });
}

async function guiRunning() {
  const { stdout } = await run('tasklist.exe', ['/FI', 'IMAGENAME eq openvpn-gui.exe', '/NH']);
  return /openvpn-gui\.exe/i.test(stdout);
}

// Reads OpenVPN's own log for this profile: tells "connected" apart from "connecting" and
// surfaces the real error (wrong password, bad config, server unreachable) instead of guessing.
function readLogState() {
  try {
    const text = fs.readFileSync(path.join(LOG_DIR, `${PROFILE}.log`), 'utf8');
    const lines = text.split(/\r?\n/);
    let start = 0;
    for (let i = lines.length - 1; i >= 0; i--) if (/OpenVPN \d+\.\d+.*built on/.test(lines[i])) { start = i; break; }
    let run = lines.slice(start);
    const doneAt = run.map((l) => /Initialization Sequence Completed/.test(l)).lastIndexOf(true);
    const done = doneAt >= 0;
    if (done) run = run.slice(doneAt); // errors from attempts that later succeeded don't count
    const has = (re) => run.some((l) => re.test(l));
    const lastMatch = (re) => [...run].reverse().find((l) => re.test(l)) || '';
    const cipher = (lines.slice(start).reverse().find((l) => /Data Channel: cipher/.test(l)) || '').match(/cipher '([^']+)'/);
    const cipherName = cipher ? cipher[1] : '';
    let error = '';
    if (has(/AUTH_FAILED/)) error = 'The server rejected the login (AUTH_FAILED).';
    else if (has(/Options error/)) error = 'Config error: ' + lastMatch(/Options error/).replace(/^.*Options error:\s*/, '');
    else if (has(/Exiting due to fatal error|fatal error/i)) error = 'OpenVPN stopped: ' + lastMatch(/fatal error/i).replace(/^\S+ \S+ /, '');
    else if (has(/TLS Error: TLS key negotiation failed|Connection reset, restarting|SIGUSR1\[soft,connection-reset\]/)) error = 'The server is not answering properly (it may be full or offline). Try another server.';
    else if (has(/certificate verify failed|VERIFY ERROR/)) error = 'Server certificate check failed — connection refused for your safety.';
    const ended = has(/SIGTERM\[|process exiting|Closing TUN\/TAP interface/);
    if (done && !ended && /SIGUSR1|RECONNECTING/.test(run.slice(1).join('\n'))) error = error || 'Connection dropped, reconnecting…';
    const state = ended ? 'idle' : (done && !error) ? 'connected' : error ? 'error' : 'connecting';
    return { state, error: state === 'idle' ? '' : error, cipher: cipherName };
  } catch {
    return { state: 'idle', error: '', cipher: '' };
  }
}

let tunnelCheckedAt = 0;
let lastLog = { state: 'idle', error: '', cipher: '' };
async function checkTunnel(force) {
  if (!force && Date.now() - tunnelCheckedAt < 4000) return tunnelUp;
  tunnelCheckedAt = Date.now();
  const { stdout } = await run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command',
    "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -match 'TAP-Windows|OpenVPN|Wintun|WireGuard|Data Channel Offload' } | Measure-Object | Select-Object -ExpandProperty Count"], 10000);
  adapterUp = Number(stdout.trim()) > 0;
  return refreshTunnel();
}

let adapterUp = false;
// "Up" only when an adapter is up AND OpenVPN itself reports the connection complete.
function refreshTunnel() {
  lastLog = readLogState();
  tunnelUp = adapterUp && lastLog.state === 'connected';
  return tunnelUp;
}

const ALLOWED_DIRECTIVES = new Set([
  'client', 'dev', 'proto', 'remote', 'cipher', 'auth', 'resolv-retry', 'nobind', 'persist-key',
  'persist-tun', 'verb', 'remote-cert-tls', 'tls-client', 'key-direction', 'reneg-sec',
  'auth-nocache', 'pull', 'float', 'mute-replay-warnings', 'route-delay', 'tls-version-min',
  'auth-user-pass', 'connect-retry', 'connect-retry-max', 'explicit-exit-notify', 'mute',
  'remote-random', 'server-poll-timeout', 'tun-mtu', 'mssfix', 'fragment', 'verify-x509-name',
  'tls-cipher', 'tls-ciphersuites', 'data-ciphers', 'data-ciphers-fallback', 'ping', 'ping-restart',
  'ping-timer-rem', 'sndbuf', 'rcvbuf', 'fast-io', 'tun-mtu-extra', 'pull-filter', 'ncp-ciphers',
]);
const ALLOWED_BLOCKS = new Set(['ca', 'cert', 'key', 'tls-auth', 'tls-crypt', 'tls-crypt-v2', 'extra-certs']);
const HOST_RE = /^([A-Za-z0-9-]{1,63}\.)*[A-Za-z0-9-]{1,63}$/;

// expectedIp: only that remote is allowed (VPN Gate). null: any valid hostname/IP (imported configs).
function sanitizeConfig(raw, expectedIp) {
  const out = [];
  const lines = raw.replace(/\r/g, '').split('\n');
  let block = null;
  let sawRemote = false;
  for (const line0 of lines) {
    const line = line0.trim();
    if (block) {
      if (line === `</${block}>`) { out.push(line); block = null; continue; }
      if (!/^[A-Za-z0-9+/=\- #:]*$/.test(line)) throw new Error('Unexpected data inside certificate block');
      out.push(line);
      continue;
    }
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const open = line.match(/^<([a-z0-9-]+)>$/);
    if (open) {
      if (!ALLOWED_BLOCKS.has(open[1])) throw new Error(`Blocked config section <${open[1]}>`);
      block = open[1];
      out.push(line);
      continue;
    }
    const [name, ...args] = line.split(/\s+/);
    if (!ALLOWED_DIRECTIVES.has(name)) continue; // drop anything not allowlisted (up, down, plugin, ...)
    if (args.some((a) => /[`$|&<>\\]/.test(a))) continue;
    if (name === 'auth-user-pass' && args.length) continue; // no reading password files from disk
    if (name === 'dev' && !/^tun\d*$/.test(args[0] || '')) continue;
    if (name === 'proto' && !/^(tcp|udp|tcp-client|tcp4|udp4|tcp6|udp6|tcp4-client)$/.test(args[0] || '')) continue;
    if (name === 'pull-filter' && args[0] !== 'ignore') continue;
    if (name === 'remote') {
      if (expectedIp ? args[0] !== expectedIp : !(netNode.isIP(args[0]) || HOST_RE.test(args[0] || ''))) continue;
      if (args[1] && !/^\d{1,5}$/.test(args[1])) continue;
      if (args[2] && !/^(tcp|udp|tcp-client|tcp4|udp4)$/.test(args[2])) continue;
      sawRemote = true;
    }
    out.push([name, ...args].join(' '));
  }
  if (block) throw new Error('Unterminated certificate block');
  if (!sawRemote) throw new Error('Config has no valid server address');

  if (expectedIp) {
    // VPN Gate's public servers use the published login vpn / vpn. Sending it inline avoids
    // AUTH_FAILED retries and a password pop-up. (Imported configs keep their own login prompt.)
    for (let i = out.length - 1; i >= 0; i--) if (/^auth-user-pass\b/.test(out[i])) out.splice(i, 1);
    out.push('<auth-user-pass>', 'vpn', 'vpn', '</auth-user-pass>');
  }

  out.push(
    '',
    '# --- CrbHub hardening ---',
    'script-security 1',
    // only accept a certificate made for a SERVER (stops another client from impersonating it)
    ...(out.some((l) => l.startsWith('remote-cert-tls')) ? [] : ['remote-cert-tls server']),
    'data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC:AES-128-CBC',
    'data-ciphers-fallback AES-128-CBC',
    // DNS only through the tunnel
    'block-outside-dns',
    // all IPv4 AND IPv6 into the tunnel; IPv6 is then dropped so it can't leak around the VPN
    'pull-filter ignore "redirect-gateway"',
    'pull-filter ignore "route-ipv6"',
    'pull-filter ignore "ifconfig-ipv6"',
    // private dummy IPv6 on the tunnel so the IPv6 default route can be installed there;
    // block-ipv6 then answers every IPv6 packet locally instead of letting it leave via your ISP
    'ifconfig-ipv6 fd15:c4b0:7e57::2/64 fd15:c4b0:7e57::1',
    'redirect-gateway def1 ipv6',
    'block-ipv6',
    'auth-nocache'
  );
  return out.join('\r\n') + '\r\n';
}

// ---------- server list ----------
function parseList(text) {
  const servers = [];
  const configs = new Map();
  for (const line of text.split(/\r?\n/)) {
    if (!line || line.startsWith('*') || line.startsWith('#')) continue;
    const f = line.split(',');
    if (f.length < 15) continue;
    const configB64 = f[f.length - 1];
    const [host, ip, score, ping, speed, country, cc, sessions, uptime, , , logType, operator] = f;
    if (!/^[A-Za-z0-9-]{1,64}$/.test(host) || netNode.isIP(ip) !== 4 || !configB64) continue;
    const id = `${host}-${ip}`;
    configs.set(id, { ip, configB64 });
    servers.push({
      id, host, ip,
      score: Number(score) || 0,
      ping: Number(ping) || null,
      speedMbps: Math.round((Number(speed) || 0) / 1e6),
      country: String(country).slice(0, 40),
      cc: /^[A-Z]{2}$/.test(cc) ? cc : '??',
      sessions: Number(sessions) || 0,
      uptimeDays: Math.round((Number(uptime) || 0) / 86400000),
      logPolicy: String(logType || '').slice(0, 40),
      operator: String(operator || '').slice(0, 60),
      source: 'VPN Gate',
    });
  }
  servers.sort((a, b) => b.score - a.score);
  return { servers: servers.slice(0, 400), configs };
}

async function listServers(ses, force) {
  const importedList = [...imported.entries()].map(([id, v]) => ({
    id, host: v.name, ip: v.remote, score: 0, ping: null, speedMbps: 0, country: 'Imported', cc: '★',
    sessions: 0, uptimeDays: 0, logPolicy: 'Provider policy', operator: 'You', source: 'Imported',
  }));
  if (!force && Date.now() - cache.at < CACHE_MS && cache.servers.length) return [...importedList, ...cache.servers];
  const res = await ses.fetch(LIST_URL, { cache: 'no-store' });
  if (!res.ok) throw new Error(`Server list unavailable (HTTP ${res.status})`);
  const text = await res.text();
  if (text.length > 30 * 1024 * 1024) throw new Error('Server list too large');
  const parsed = parseList(text);
  if (!parsed.servers.length) throw new Error('Server list was empty or unreadable');
  cache = { at: Date.now(), ...parsed };
  return [...importedList, ...parsed.servers];
}

function importConfig(filePath) {
  const st = fs.statSync(filePath);
  if (st.size > 512 * 1024) throw new Error('File too large for an OpenVPN config');
  const safe = sanitizeConfig(fs.readFileSync(filePath, 'utf8'), null);
  const remote = (safe.match(/^remote\s+(\S+)/m) || [])[1] || '?';
  const name = path.basename(filePath).replace(/\.ovpn$/i, '').replace(/[^\w .-]/g, '').slice(0, 50) || 'Imported';
  const id = `imported-${Date.now().toString(36)}`;
  imported.set(id, { name, config: safe, remote });
  return { id, name, remote };
}

async function connect(id) {
  const gui = findOpenVpnGui();
  if (!gui) throw new Error('OPENVPN_MISSING');
  let safe;
  if (imported.has(id)) safe = imported.get(id).config;
  else {
    const entry = cache.configs.get(id);
    if (!entry) throw new Error('Unknown server, refresh the list');
    safe = sanitizeConfig(Buffer.from(entry.configB64, 'base64').toString('utf8'), entry.ip);
  }

  if (connectedId) {
    await disconnect(true);
    // let OpenVPN finish tearing the old tunnel down before starting the new one
    for (let i = 0; i < 16 && readLogState().state !== 'idle'; i++) await new Promise((r) => setTimeout(r, 500));
  }
  fs.mkdirSync(CONFIG_DIR, { recursive: true });
  for (const old of LEGACY_PROFILES) fs.rmSync(path.join(CONFIG_DIR, `${old}.ovpn`), { force: true });
  fs.writeFileSync(path.join(CONFIG_DIR, `${PROFILE}.ovpn`), safe, { encoding: 'utf8' });
  tunnelCheckedAt = 0;

  if (await guiRunning()) {
    await run(gui, ['--command', 'rescan']);
    await run(gui, ['--command', 'connect', PROFILE]);
  } else {
    const child = spawn(gui, ['--connect', `${PROFILE}.ovpn`], { detached: true, stdio: 'ignore' });
    child.unref();
  }
  connectedId = id;
  notify();
  return { connecting: id };
}

async function disconnect(keepRotation) {
  const gui = findOpenVpnGui();
  if (gui && (await guiRunning())) {
    for (const p of [PROFILE, ...LEGACY_PROFILES]) await run(gui, ['--command', 'disconnect', p]);
  }
  connectedId = null;
  tunnelUp = false;
  adapterUp = false;
  tunnelCheckedAt = 0;
  adoptCheckedAt = Date.now(); // don't re-adopt the tunnel while it is still shutting down
  if (!keepRotation && rotation.target === 'vpn') setRotation({ minutes: 0 });
  notify();
  return { disconnected: true };
}

// ---------- Tor ----------
function portOpen(port) {
  return new Promise((resolve) => {
    const s = netNode.connect({ host: '127.0.0.1', port });
    const done = (ok) => { s.destroy(); resolve(ok); };
    s.setTimeout(600, () => done(false));
    s.once('connect', () => done(true));
    s.once('error', () => done(false));
  });
}

async function detectTor() {
  for (const p of [9150, 9050]) if (await portOpen(p)) return p;
  return null;
}

async function setTor(ses, on) {
  if (on) {
    const port = await detectTor();
    if (!port) throw new Error('TOR_MISSING');
    await route.apply(ses, { mode: 'tor', proxy: `socks5://127.0.0.1:${port}`, label: 'Tor network' });
  } else if (route.get().mode === 'tor') {
    await route.apply(ses, { mode: 'direct' });
  }
  return route.get();
}

// ---------- proxy routing ----------
async function useProxy(ses, url) {
  if (!url) {
    if (route.get().mode === 'proxy') await route.apply(ses, { mode: 'direct' });
    if (rotation.target === 'proxy') setRotation({ minutes: 0 });
    return route.get();
  }
  const info = proxy.get(url);
  const label = info ? `${info.country} proxy (${info.ip})` : url;
  return route.apply(ses, { mode: 'proxy', proxy: url, label, meta: info });
}

// ---------- proxy failover: public proxies die often; replace a dead one automatically ----------
let healthBusy = false;
async function proxyHealthCheck(ses, onNotice) {
  const cur = route.get();
  if (cur.mode !== 'proxy' || healthBusy) return;
  healthBusy = true;
  try {
    if (await proxy.probe(98, cur.proxy, 9000)) return;
    if (await proxy.probe(98, cur.proxy, 9000)) return; // second chance
    proxy.remove(cur.proxy);
    const prefer = rotation.country || (cur.meta && cur.meta.cc) || '';
    const pool = proxy.list();
    const ordered = [...pool.filter((p) => p.cc === prefer), ...pool.filter((p) => p.cc !== prefer)];
    for (const cand of ordered.slice(0, 8)) {
      const ok = await proxy.probe(98, cand.proxy, 8000);
      if (ok) {
        await useProxy(ses, cand.proxy);
        onNotice(`Proxy stopped responding. Switched to ${cand.country} (${cand.ip}).`);
        return;
      }
      proxy.remove(cand.proxy);
    }
    onNotice('Your proxy stopped responding and no backup works. Find new proxies in the VPN tab.');
  } finally {
    healthBusy = false;
  }
}

// ---------- rotation ("change location every N minutes") ----------
let rotateSes = null;
async function rotateNow() {
  try {
    if (rotation.target === 'vpn') {
      let pool = cache.servers.filter((s) => !rotation.country || s.cc === rotation.country);
      pool = pool.filter((s) => s.id !== connectedId);
      if (!pool.length) return;
      const pick = pool[Math.floor(Math.random() * Math.min(pool.length, 25))];
      await connect(pick.id);
    } else if (rotation.target === 'proxy' && rotateSes) {
      let pool = proxy.list().filter((p) => !rotation.country || p.cc === rotation.country);
      pool = pool.filter((p) => p.proxy !== route.get().proxy);
      if (!pool.length) return;
      await useProxy(rotateSes, pool[Math.floor(Math.random() * Math.min(pool.length, 15))].proxy);
    }
  } catch { /* try again next tick */ }
  rotation.nextAt = Date.now() + rotation.minutes * 60000;
  notify();
}

function setRotation({ minutes, target, country }, ses) {
  clearInterval(rotation.timer);
  rotation = {
    minutes: Math.max(0, Math.min(240, Number(minutes) || 0)),
    target: target === 'proxy' ? 'proxy' : 'vpn',
    country: /^[A-Z]{2}$/.test(country || '') ? country : '',
    timer: null,
    nextAt: 0,
  };
  if (ses) rotateSes = ses;
  if (rotation.minutes > 0) {
    rotation.timer = setInterval(rotateNow, rotation.minutes * 60000);
    rotation.nextAt = Date.now() + rotation.minutes * 60000;
  }
  notify();
  return getRotation();
}

function getRotation() {
  const { minutes, target, country, nextAt } = rotation;
  return { minutes, target, country, nextAt };
}

// If CrbHub was closed while its VPN stayed connected, pick that connection back up on start.
let adoptCheckedAt = 0;
async function adoptExisting() {
  if (connectedId || Date.now() - adoptCheckedAt < 15000) return;
  adoptCheckedAt = Date.now();
  if (readLogState().state !== 'connected') return;
  await checkTunnel(true);
  if (!adapterUp) return;
  let remote = '';
  try { remote = (fs.readFileSync(path.join(CONFIG_DIR, `${PROFILE}.ovpn`), 'utf8').match(/^remote\s+(\S+)/m) || [])[1] || ''; } catch { /* none */ }
  const match = cache.servers.find((s) => s.ip === remote);
  connectedId = match ? match.id : `existing-${remote || 'vpn'}`;
  adoptedName = match ? '' : `already connected · ${remote || 'CrbHub VPN'}`;
  refreshTunnel();
}
let adoptedName = '';

async function status() {
  await adoptExisting();
  if (connectedId) { await checkTunnel(); refreshTunnel(); }
  const conn = connectedId && (cache.servers.find((s) => s.id === connectedId) || (imported.get(connectedId) && { host: imported.get(connectedId).name, country: 'Imported' }));
  return {
    openvpnInstalled: !!findOpenVpnGui(),
    connectedId,
    connectedName: conn ? `${conn.country} · ${conn.host}` : (connectedId ? adoptedName : ''),
    tunnelUp,
    vpnState: connectedId ? (tunnelUp ? 'connected' : lastLog.state === 'error' ? 'error' : 'connecting') : 'off',
    vpnError: connectedId ? lastLog.error : '',
    vpnCipher: tunnelUp ? lastLog.cipher : '',
    torAvailable: (await detectTor()) !== null,
    torOn: route.get().mode === 'tor',
    route: route.get(),
    rotation: getRotation(),
  };
}

function isConnected() { return !!connectedId; }

function isProtected() {
  return route.isMasked() || tunnelUp;
}

// Your public IPv4 and IPv6 as the browser sees them. IPv6 should be "none" while the VPN is up
// (block-ipv6); if it shows an address, IPv6 is leaking around the tunnel.
async function checkIp(ses) {
  // ask several independent services at once and take the first good answer (slow VPN servers
  // often make a single service time out)
  const parse = (txt) => {
    const candidates = [
      (txt.match(/"ip"\s*:\s*"([^"]+)"/) || [])[1], // JSON
      (txt.match(/^ip=(.+)$/m) || [])[1], // Cloudflare trace
      txt.trim(), // plain text
    ];
    return candidates.map((c) => (c || '').trim()).find((c) => netNode.isIP(c)) || null;
  };
  const ask = async (url) => {
    const r = await ses.fetch(url, { cache: 'no-store', signal: AbortSignal.timeout(12000) });
    const v = parse(await r.text());
    if (!v) throw new Error('no ip');
    return v;
  };
  const first = (urls) => Promise.any(urls.map(ask)).catch(() => null);
  const [ip, ipv6] = await Promise.all([
    first(['https://1.1.1.1/cdn-cgi/trace', 'https://api.ipify.org?format=json', 'https://ipv4.icanhazip.com/', 'https://ipwho.is/?fields=ip']),
    first(['https://[2606:4700:4700::1111]/cdn-cgi/trace', 'https://api6.ipify.org?format=json', 'https://ipv6.icanhazip.com/']),
  ]);
  return { ip, ipv6, tunnelUp, ipv6Leak: !!(tunnelUp && ipv6) };
}

module.exports = {
  listServers, connect, disconnect, setTor, useProxy, status, checkIp, importConfig, setRotation, getRotation,
  rotateNow, isProtected, isConnected, setNotifier, checkTunnel, proxyHealthCheck,
  _test: { sanitizeConfig, parseList },
};
