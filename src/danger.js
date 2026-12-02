'use strict';
// Operations that need Windows admin rights (one UAC "Yes" each):
//  - securely wipe a REMOVABLE drive the user explicitly chose (full zero-fill format)
//  - manage a CrbHub-controlled block list in the Windows hosts file (ad/tracker self-defence)
// Both run a fixed, validated script elevated and report the real result via a temp file.

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFile } = require('child_process');

function psQuote(s) { return "'" + String(s).replace(/'/g, "''") + "'"; }
const HOSTS = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'drivers', 'etc', 'hosts');
const MARK_START = '# >>> CrbHub block start (do not edit this section)';
const MARK_END = '# <<< CrbHub block end';

// Run a script elevated; the inner script writes OK/ERR to resultFile so we learn the true outcome.
function elevatedRun(scriptBody, timeoutMs = 180000) {
  const resultFile = path.join(os.tmpdir(), `crbhub-elev-${crypto.randomBytes(6).toString('hex')}.txt`);
  const inner = `try { ${scriptBody}; 'OK' | Out-File -LiteralPath ${psQuote(resultFile)} -Encoding utf8 } catch { ('ERR: ' + $_.Exception.Message) | Out-File -LiteralPath ${psQuote(resultFile)} -Encoding utf8 }`;
  const encoded = Buffer.from(inner, 'utf16le').toString('base64');
  const launcher = `try { Start-Process -FilePath powershell.exe -Verb RunAs -WindowStyle Hidden -Wait -ArgumentList '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-EncodedCommand','${encoded}'; 'LAUNCHED' } catch { 'DENIED' }`;
  return new Promise((resolve) => {
    execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', launcher], { windowsHide: true, timeout: timeoutMs }, (_err, stdout) => {
      const launched = /LAUNCHED/.test(String(stdout || ''));
      let result = '';
      try { result = fs.readFileSync(resultFile, 'utf8').replace(/^\uFEFF/, '').trim(); fs.rmSync(resultFile, { force: true }); } catch { /* none */ }
      if (!launched && !result) return resolve({ ok: false, denied: true, message: 'You said No to the Windows admin prompt.' });
      if (result.startsWith('ERR:')) return resolve({ ok: false, message: result.slice(4).trim() });
      if (result === 'OK') return resolve({ ok: true });
      resolve({ ok: false, message: result || 'The elevated task did not report success.' });
    });
  });
}

// ---------------- secure drive wipe ----------------
async function wipeDrive(letter, label) {
  const L = String(letter || '').toUpperCase().replace(/[^A-Z]/g, '');
  if (!/^[D-Z]$/.test(L)) throw new Error('Pick a valid removable drive (D: or later).');
  const newLabel = String(label || 'WIPED').replace(/[^A-Za-z0-9 _-]/g, '').slice(0, 11) || 'WIPED';
  // The elevated script re-checks that this really is a removable, non-system disk before formatting.
  const body = [
    `$v = Get-Volume -DriveLetter ${L} -ErrorAction Stop`,
    `$p = Get-Partition -DriveLetter ${L} -ErrorAction Stop`,
    `$disk = $p | Get-Disk`,
    `if ($disk.IsBoot -or $disk.IsSystem) { throw 'Refusing: that drive is a system/boot disk.' }`,
    `if ($disk.BusType -notin @('USB','SD','MMC')) { throw 'Refusing: that drive is not a removable USB/SD device.' }`,
    `$fs = if ($v.FileSystemType -and $v.FileSystemType -ne 'Unknown') { $v.FileSystemType } else { 'exFAT' }`,
    `Format-Volume -DriveLetter ${L} -FileSystem $fs -Full -Force -NewFileSystemLabel ${psQuote(newLabel)} -Confirm:$false | Out-Null`,
  ].join('; ');
  const r = await elevatedRun(body, 20 * 60 * 1000); // a full overwrite can take a while
  if (!r.ok) throw new Error(r.message || 'Wipe failed.');
  return { ok: true, drive: L + ':', label: newLabel };
}

// ---------------- hosts-file ad/tracker blocker ----------------
const BLOCKLIST = [
  'doubleclick.net', 'googlesyndication.com', 'googleadservices.com', 'google-analytics.com', 'googletagmanager.com', 'googletagservices.com', 'adservice.google.com',
  'ads.yahoo.com', 'adsystem.amazon.com', 'amazon-adsystem.com', 'ads.youtube.com', 'ad.doubleclick.net', 'pagead2.googlesyndication.com',
  'facebook.net', 'connect.facebook.net', 'pixel.facebook.com', 'ads.pinterest.com', 'analytics.twitter.com', 'ads-twitter.com', 'static.ads-twitter.com',
  'scorecardresearch.com', 'quantserve.com', 'adnxs.com', 'rubiconproject.com', 'pubmatic.com', 'criteo.com', 'criteo.net', 'taboola.com', 'outbrain.com',
  'moatads.com', 'adcolony.com', 'applovin.com', 'chartbeat.com', 'hotjar.com', 'mixpanel.com', 'segment.io', 'fullstory.com', 'bugsnag.com',
  'mc.yandex.ru', 'app-measurement.com', 'crashlytics.com', 'branch.io', 'appsflyer.com', 'adjust.com', 'kochava.com', 'bluekai.com', 'demdex.net', 'omtrdc.net',
];
function buildBlock(domains) {
  const lines = [MARK_START];
  for (const d of domains) { lines.push(`0.0.0.0 ${d}`); lines.push(`0.0.0.0 www.${d}`); }
  lines.push(MARK_END);
  return lines.join('\r\n');
}
function readHosts() { try { return fs.readFileSync(HOSTS, 'utf8'); } catch { return null; } }
function stripBlock(text) {
  const re = new RegExp(`\\r?\\n?${MARK_START.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}[\\s\\S]*?${MARK_END.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`, 'g');
  return text.replace(re, '').replace(/\s+$/, '') + '\r\n';
}
function hostsStatus() {
  const text = readHosts();
  if (text == null) return { readable: false, enabled: false, count: 0, available: BLOCKLIST.length };
  const enabled = text.includes(MARK_START);
  const count = enabled ? (text.match(/^\s*0\.0\.0\.0\s+(?!www\.)/gim) || []).length : 0;
  return { readable: true, enabled, count, available: BLOCKLIST.length };
}
async function hostsEnable() {
  const current = readHosts();
  if (current == null) throw new Error('Cannot read the Windows hosts file.');
  const next = stripBlock(current).replace(/\r?\n$/, '') + '\r\n\r\n' + buildBlock(BLOCKLIST) + '\r\n';
  const tmp = path.join(os.tmpdir(), `crbhub-hosts-${crypto.randomBytes(6).toString('hex')}.txt`);
  fs.writeFileSync(tmp, next, 'utf8');
  const body = `Copy-Item -LiteralPath ${psQuote(tmp)} -Destination ${psQuote(HOSTS)} -Force; ipconfig /flushdns | Out-Null`;
  const r = await elevatedRun(body);
  fs.rmSync(tmp, { force: true });
  if (!r.ok) throw new Error(r.message || 'Could not update the hosts file.');
  return hostsStatus();
}
async function hostsDisable() {
  const current = readHosts();
  if (current == null) throw new Error('Cannot read the Windows hosts file.');
  const next = stripBlock(current);
  const tmp = path.join(os.tmpdir(), `crbhub-hosts-${crypto.randomBytes(6).toString('hex')}.txt`);
  fs.writeFileSync(tmp, next, 'utf8');
  const body = `Copy-Item -LiteralPath ${psQuote(tmp)} -Destination ${psQuote(HOSTS)} -Force; ipconfig /flushdns | Out-Null`;
  const r = await elevatedRun(body);
  fs.rmSync(tmp, { force: true });
  if (!r.ok) throw new Error(r.message || 'Could not update the hosts file.');
  return hostsStatus();
}

module.exports = { wipeDrive, hostsStatus, hostsEnable, hostsDisable, BLOCKLIST, _test: { buildBlock, stripBlock, psQuote } };
