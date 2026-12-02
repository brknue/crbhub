'use strict';
// Connection Monitor: who is connected to this PC right now, in which direction, from where,
// and which program owns each connection. Uses Windows' own netstat (no admin needed).
// New INCOMING connections from other machines raise an alert, like an incoming call.

const net = require('net');
const dns = require('dns').promises;
const { execFile } = require('child_process');

function run(file, args, timeout = 10000) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout, maxBuffer: 16 * 1024 * 1024 }, (err, stdout) => resolve(stdout || ''));
  });
}

// "0.0.0.0:135", "[::]:135", "[fe80::1%12]:5353", "*:*"
function splitAddr(s) {
  if (!s || s === '*:*') return { ip: '*', port: 0 };
  const m = s.match(/^\[([^\]]+)\]:(\d+|\*)$/) || s.match(/^([^:]+):(\d+|\*)$/);
  if (!m) return { ip: s, port: 0 };
  return { ip: m[1].replace(/%\d+$/, ''), port: m[2] === '*' ? 0 : Number(m[2]) };
}

function parseNetstat(text) {
  const rows = [];
  for (const line of text.split(/\r?\n/)) {
    const p = line.trim().split(/\s+/);
    if (p[0] === 'TCP' && p.length >= 5) {
      const l = splitAddr(p[1]); const r = splitAddr(p[2]);
      rows.push({ proto: 'TCP', lip: l.ip, lport: l.port, rip: r.ip, rport: r.port, state: p[3], pid: Number(p[4]) || 0 });
    } else if (p[0] === 'UDP' && p.length >= 4) {
      const l = splitAddr(p[1]); const r = splitAddr(p[2]);
      rows.push({ proto: 'UDP', lip: l.ip, lport: l.port, rip: r.ip, rport: r.port, state: '', pid: Number(p[p.length - 1]) || 0 });
    }
  }
  return rows;
}

function parseTasklist(csv) {
  const map = new Map();
  for (const line of csv.split(/\r?\n/)) {
    const m = line.match(/^"([^"]*)","(\d+)"/);
    if (m) map.set(Number(m[2]), m[1]);
  }
  return map;
}

function isLoopback(ip) { return /^127\./.test(ip) || ip === '::1'; }
function isUnspecified(ip) { return ip === '0.0.0.0' || ip === '::' || ip === '*'; }
function isPrivate(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || a === 127 || (a === 100 && b >= 64 && b <= 127);
  }
  const l = ip.toLowerCase();
  return l === '::1' || l.startsWith('fe80') || l.startsWith('fc') || l.startsWith('fd');
}
function scopeOf(ip) { return isLoopback(ip) ? 'this PC' : isPrivate(ip) ? 'local network' : 'internet'; }

// ---------------- monitor state ----------------
let procNames = new Map();
let procAt = 0;
const seen = new Map(); // key -> connection record
let timer = null;
let users = 0;
let listeners = { update: () => {}, incoming: () => {} };
let firstPass = true;
const incomingLog = []; // newest first, max 300

async function refreshProcesses() {
  if (Date.now() - procAt < 8000) return;
  procAt = Date.now();
  procNames = parseTasklist(await run('tasklist.exe', ['/fo', 'csv', '/nh']));
}

function classify(rows) {
  const listenTcp = new Set();
  for (const r of rows) if (r.proto === 'TCP' && r.state === 'LISTENING') listenTcp.add(r.lport);
  return rows.map((r) => {
    let direction;
    if (r.proto === 'TCP' && r.state === 'LISTENING') direction = 'listening';
    else if (r.proto === 'UDP') direction = 'listening';
    else direction = listenTcp.has(r.lport) && !listenTcp.has(r.rport) ? 'incoming' : 'outgoing';
    return { ...r, direction, scope: isUnspecified(r.rip) ? '' : scopeOf(r.rip), process: r.pid === 0 ? '(closing — program already gone)' : procNames.get(r.pid) || (r.pid === 4 ? 'System' : `PID ${r.pid}`) };
  });
}

async function tick() {
  await refreshProcesses();
  const rows = classify(parseNetstat(await run('netstat.exe', ['-ano'])));
  const now = Date.now();
  const live = new Set();
  for (const r of rows) {
    const key = `${r.proto}|${r.lip}|${r.lport}|${r.rip}|${r.rport}|${r.pid}`;
    live.add(key);
    const prev = seen.get(key);
    if (prev) { Object.assign(prev, r, { lastSeen: now, closed: false }); continue; }
    const rec = { key, ...r, firstSeen: now, lastSeen: now, closed: false };
    seen.set(key, rec);
    // a NEW connection someone else opened to this PC = an incoming "call"
    if (!firstPass && r.direction === 'incoming' && r.scope !== 'this PC') {
      const call = { time: now, ip: r.rip, rport: r.rport, lport: r.lport, process: r.process, pid: r.pid, scope: r.scope, proto: r.proto };
      incomingLog.unshift(call);
      if (incomingLog.length > 300) incomingLog.pop();
      listeners.incoming(call);
    }
  }
  for (const [key, rec] of seen) {
    if (!live.has(key)) {
      if (!rec.closed) { rec.closed = true; rec.closedAt = now; }
      if (now - rec.closedAt > 120000) seen.delete(key); // keep closed ones visible for 2 min
    }
  }
  // on start, existing incoming connections are listed in the log (marked) but don't alert
  if (firstPass) {
    for (const r of rows) {
      if (r.direction === 'incoming' && r.scope !== 'this PC') {
        incomingLog.push({ time: now, ip: r.rip, rport: r.rport, lport: r.lport, process: r.process, pid: r.pid, scope: r.scope, proto: r.proto, existing: true });
      }
    }
  }
  firstPass = false;
  listeners.update(snapshot());
}

function snapshot() {
  const list = [...seen.values()].sort((a, b) => b.firstSeen - a.firstSeen);
  return { at: Date.now(), connections: list.slice(0, 1500), incomingLog: incomingLog.slice(0, 300) };
}

function start(on) {
  listeners = { ...listeners, ...on };
  users++;
  if (!timer) {
    firstPass = true;
    tick().catch(() => {});
    timer = setInterval(() => tick().catch(() => {}), 2000);
  }
  return snapshot();
}

function stop() {
  users = Math.max(0, users - 1);
  if (users === 0 && timer) { clearInterval(timer); timer = null; }
  return true;
}

// ---------------- who owns an IP (cached) ----------------
const ipCache = new Map();
let lookupsInFlight = 0;
async function enrich(ses, ip) {
  if (!net.isIP(ip)) throw new Error('Not an IP');
  if (ipCache.has(ip)) return ipCache.get(ip);
  const info = { ip, scope: scopeOf(ip), hostname: '' };
  try {
    const names = await Promise.race([dns.reverse(ip), new Promise((_, rej) => setTimeout(() => rej(new Error('t')), 2500))]);
    info.hostname = names[0] || '';
  } catch { /* no reverse name */ }
  if (info.scope === 'internet') {
    while (lookupsInFlight >= 3) await new Promise((r) => setTimeout(r, 150));
    lookupsInFlight++;
    try {
      const r = await ses.fetch(`https://ipwho.is/${encodeURIComponent(ip)}?fields=success,country,country_code,region,city,connection,timezone`, { cache: 'no-store', signal: AbortSignal.timeout(8000) });
      const j = await r.json();
      if (j.success) {
        const c = j.connection || {};
        Object.assign(info, { country: j.country, cc: j.country_code, region: j.region, city: j.city, isp: c.isp, org: c.org, asn: c.asn ? `AS${c.asn}` : '', domain: c.domain, timezone: j.timezone && j.timezone.id });
      }
    } catch { /* offline or rate-limited */ } finally { lookupsInFlight--; }
  } else {
    info.country = info.scope === 'local network' ? 'Your local network' : 'This PC';
  }
  ipCache.set(ip, info);
  return info;
}

module.exports = { start, stop, snapshot, enrich, _test: { parseNetstat, parseTasklist, splitAddr, classify, isPrivate, scopeOf } };
