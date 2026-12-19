'use strict';
// Read-only system inspection: list removable drives, scan your local network, and audit Windows security.
// Nothing here changes your PC; the network scan only touches devices on your own home network.

const os = require('os');
const dns = require('dns');
const { execFile } = require('child_process');

function ps(script, timeout = 20000) {
  return new Promise((resolve, reject) => {
    execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { windowsHide: true, timeout, maxBuffer: 8 * 1024 * 1024 }, (err, stdout) => {
      if (err && !stdout) return reject(err);
      resolve(String(stdout || ''));
    });
  });
}
async function psJson(script, timeout) {
  const out = (await ps(script, timeout)).trim();
  if (!out) return null;
  try { return JSON.parse(out); } catch { return null; }
}

// ---------------- removable drives (safe-to-wipe candidates only) ----------------
async function removableDrives() {
  // DriveType 2 = removable media (USB flash drives). Fixed/external HDDs (type 3) are intentionally excluded.
  const sys = (process.env.SystemDrive || 'C:').toUpperCase();
  const j = await psJson(`Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2' | Select-Object DeviceID,VolumeName,Size,FreeSpace,FileSystem | ConvertTo-Json -Depth 3`);
  const arr = !j ? [] : Array.isArray(j) ? j : [j];
  return arr
    .map((d) => ({ letter: d.DeviceID, label: d.VolumeName || '(no label)', sizeGB: d.Size ? +(d.Size / 1e9).toFixed(1) : 0, freeGB: d.FreeSpace ? +(d.FreeSpace / 1e9).toFixed(1) : 0, fs: d.FileSystem || 'unknown' }))
    .filter((d) => d.letter && d.letter.toUpperCase() !== sys);
}

// ---------------- local network scan ----------------
function localIPv4() {
  for (const list of Object.values(os.networkInterfaces())) for (const a of list || []) if (a.family === 'IPv4' && !a.internal) return { ip: a.address, mask: a.netmask, mac: (a.mac || '').toLowerCase() };
  return null;
}
function pingOne(ip) {
  return new Promise((res) => execFile('ping', ['-n', '1', '-w', '300', ip], { windowsHide: true, timeout: 2500 }, (_e, out) => res(/TTL=/i.test(String(out)))));
}
function arpTable() {
  return new Promise((res) => execFile('arp', ['-a'], { windowsHide: true, timeout: 8000 }, (_e, out) => {
    const map = {};
    for (const line of String(out || '').split(/\r?\n/)) {
      const m = /^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+(\w+)/.exec(line);
      if (m) map[m[1]] = m[2].toLowerCase().replace(/-/g, ':');
    }
    return res(map);
  }));
}
function rdns(ip) {
  return new Promise((res) => { const t = setTimeout(() => res(''), 700); dns.reverse(ip, (e, names) => { clearTimeout(t); res(e ? '' : (names && names[0]) || ''); }); });
}
const OUI = { '00:1a:11': 'Google', '3c:5a:b4': 'Google', 'd8:eb:46': 'Google', '00:17:88': 'Philips Hue', 'fc:fb:fb': 'Cisco', '00:50:56': 'VMware', '00:1c:42': 'Parallels', 'b8:27:eb': 'Raspberry Pi', 'dc:a6:32': 'Raspberry Pi', 'e4:5f:01': 'Raspberry Pi', '00:1d:d8': 'Microsoft', '50:1a:c5': 'Microsoft', '7c:2e:bd': 'Amazon', 'fc:65:de': 'Amazon', '68:37:e9': 'Amazon', 'ac:de:48': 'Apple', 'f0:18:98': 'Apple', '3c:06:30': 'Apple', 'a4:83:e7': 'Apple', '88:66:5a': 'Apple', '00:1e:c2': 'Apple', '5c:cf:7f': 'Espressif (IoT)', '24:0a:c4': 'Espressif (IoT)', '48:5d:36': 'Samsung', '00:12:fb': 'Samsung', 'a0:02:dc': 'Amazon' };
function vendorOf(mac) { return mac ? (OUI[mac.slice(0, 8)] || '') : ''; }

async function lanScan(onProgress) {
  const me = localIPv4();
  if (!me) throw new Error('No active network connection found.');
  const base = me.ip.split('.').slice(0, 3).join('.');
  const hosts = []; for (let i = 1; i <= 254; i++) hosts.push(base + '.' + i);
  const alive = new Set(); let done = 0; const batch = 32;
  for (let i = 0; i < hosts.length; i += batch) {
    const slice = hosts.slice(i, i + batch);
    const r = await Promise.all(slice.map(pingOne));
    slice.forEach((ip, j) => { if (r[j]) alive.add(ip); });
    done += slice.length; if (onProgress) onProgress({ scanned: done, total: hosts.length, found: alive.size });
  }
  const arp = await arpTable();
  for (const ip of Object.keys(arp)) if (ip.startsWith(base + '.') && !ip.endsWith('.255')) alive.add(ip);
  const ips = [...alive].sort((a, b) => (+a.split('.')[3]) - (+b.split('.')[3]));
  const devices = await Promise.all(ips.map(async (ip) => ({ ip, mac: ip === me.ip ? me.mac : (arp[ip] || ''), vendor: vendorOf(ip === me.ip ? me.mac : arp[ip]), host: await rdns(ip), you: ip === me.ip })));
  return { local: me.ip, mask: me.mask, subnet: base + '.0/24', count: devices.length, devices };
}

// ---------------- Windows security audit (read-only) ----------------
async function securityAudit() {
  const script = `
$o=[ordered]@{}
try{$m=Get-MpComputerStatus -ErrorAction Stop; $o.defenderRealtime=[bool]$m.RealTimeProtectionEnabled; $o.defenderAV=[bool]$m.AntivirusEnabled; $o.sigAgeDays=[int]$m.AntivirusSignatureAge; $o.tamper=[bool]$m.IsTamperProtected}catch{$o.defender='unknown'}
try{$fw=Get-NetFirewallProfile -ErrorAction Stop; $o.firewall=@($fw | ForEach-Object {@{name=$_.Name; enabled=[bool]$_.Enabled}})}catch{$o.firewall='unknown'}
try{$o.uac=[int](Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -ErrorAction Stop).EnableLUA}catch{}
try{$o.telemetry=[int](Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection' -Name AllowTelemetry -ErrorAction Stop).AllowTelemetry}catch{$o.telemetry='default'}
try{$bl=Get-BitLockerVolume -ErrorAction Stop; $o.bitlocker=@($bl | ForEach-Object {@{mount=$_.MountPoint; status=$_.ProtectionStatus.ToString()}})}catch{$o.bitlocker='unknown'}
try{$o.os=(Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).Caption}catch{}
$o | ConvertTo-Json -Depth 5`;
  const j = await psJson(script, 30000) || {};
  const checks = [];
  const add = (name, ok, detail) => checks.push({ name, status: ok === null ? 'unknown' : ok ? 'ok' : 'warn', detail });
  if (j.defender === 'unknown') add('Antivirus (Defender)', null, 'Could not read — another antivirus may be managing protection.');
  else { add('Real-time virus protection', !!j.defenderRealtime, j.defenderRealtime ? 'On' : 'OFF — turn it back on in Windows Security.'); add('Virus definitions up to date', j.sigAgeDays <= 7, j.sigAgeDays == null ? '' : `${j.sigAgeDays} day(s) old`); add('Tamper protection', !!j.tamper, j.tamper ? 'On' : 'Off — stops malware disabling your antivirus.'); }
  if (Array.isArray(j.firewall)) { const off = j.firewall.filter((f) => !f.enabled); add('Windows Firewall', off.length === 0, off.length ? `OFF for: ${off.map((f) => f.name).join(', ')}` : 'On for all profiles'); } else add('Windows Firewall', null, 'Could not read.');
  if (j.uac != null) add('User Account Control (UAC)', j.uac === 1, j.uac === 1 ? 'On' : 'OFF — apps can change your PC without asking.');
  if (j.telemetry === 'default' || j.telemetry == null) add('Diagnostic data to Microsoft', null, 'Using Windows default. Set to "Required only" in Settings → Privacy for less.');
  else add('Diagnostic data to Microsoft', j.telemetry <= 1, j.telemetry <= 1 ? 'Minimised (Required only)' : 'Full/optional data is being sent — reduce it in Settings → Privacy.');
  if (Array.isArray(j.bitlocker) && j.bitlocker.length) { const sys = j.bitlocker.find((b) => /C:/.test(b.mount)) || j.bitlocker[0]; add('Drive encryption (BitLocker)', /On/i.test(sys.status), `System drive: ${sys.status}`); }
  else add('Drive encryption (BitLocker)', null, 'Could not read (usually needs admin). If your laptop is stolen, an unencrypted drive can be read.');
  const score = { ok: checks.filter((c) => c.status === 'ok').length, warn: checks.filter((c) => c.status === 'warn').length, unknown: checks.filter((c) => c.status === 'unknown').length };
  return { os: j.os || os.version(), checks, score };
}

// ---------------- Weekly privacy report card ----------------
// Adds one audit to the saved history (one entry per day, last 52 kept) and says what changed since the last one.
function grade(pct) { return pct >= 90 ? 'A' : pct >= 75 ? 'B' : pct >= 60 ? 'C' : pct >= 40 ? 'D' : 'F'; }
function recordAudit(history, r, now) {
  const known = r.score.ok + r.score.warn;
  const pct = known ? Math.round(r.score.ok / known * 100) : 0;
  const entry = { at: now, pct, grade: grade(pct), checks: Object.fromEntries(r.checks.map((c) => [c.name, c.status])) };
  const prev = (history || []).filter((h) => new Date(h.at).toDateString() !== new Date(now).toDateString());
  const last = prev[prev.length - 1];
  const changes = last ? Object.keys(entry.checks).filter((k) => last.checks[k] && last.checks[k] !== entry.checks[k]).map((k) => ({ name: k, from: last.checks[k], to: entry.checks[k] })) : [];
  return { history: prev.concat(entry).slice(-52), report: { pct, grade: entry.grade, changes, since: last ? last.at : null } };
}

module.exports = { removableDrives, lanScan, securityAudit, recordAudit, _test: { vendorOf, localIPv4, grade, recordAudit } };
