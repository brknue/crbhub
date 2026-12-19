'use strict';
// Unit checks for the security-critical parsers. Run: node test/unit.js
const assert = require('assert');
const { _test: v } = require('../src/vpn');
const { _test: p } = require('../src/privacy');

// --- config sanitizer must strip anything that can run code ---
const evil = [
  'client', 'dev tun', 'proto tcp', 'remote 1.2.3.4 443', 'remote 6.6.6.6 443',
  'up C:\\evil.bat', 'script-security 3', 'plugin evil.dll', 'route-up "calc.exe"',
  'management 0.0.0.0 7505', 'cipher AES-128-CBC',
  '<ca>', '-----BEGIN CERTIFICATE-----', 'AAAA', '-----END CERTIFICATE-----', '</ca>',
].join('\n');
const out = v.sanitizeConfig(evil, '1.2.3.4');
for (const bad of ['up ', 'plugin', 'route-up', 'management', '6.6.6.6', 'script-security 3']) {
  assert(!out.includes(bad), `sanitizer leaked: ${bad}`);
}
assert(out.includes('remote 1.2.3.4 443'));
assert(out.includes('block-outside-dns'));
assert(out.includes('-----BEGIN CERTIFICATE-----'));
assert.throws(() => v.sanitizeConfig('client\n<connection>\nremote 1.2.3.4 1\n</connection>', '1.2.3.4'));
assert.throws(() => v.sanitizeConfig('client\nremote 9.9.9.9 443', '1.2.3.4'));

// --- list parser ---
const cfg = Buffer.from('client\nremote 1.2.3.4 443').toString('base64');
const list = `*vpn_servers\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n` +
  `vpn1,1.2.3.4,1000,12,50000000,Japan,JP,5,86400000,10,10,2weeks,Op, hi, there,${cfg}\n` +
  `bad host!,1.2.3.4,1,1,1,X,XX,1,1,1,1,a,b,c,${cfg}\n*`;
const parsed = v.parseList(list);
assert.strictEqual(parsed.servers.length, 1);
assert.strictEqual(parsed.servers[0].cc, 'JP');
assert.strictEqual(parsed.servers[0].speedMbps, 50);

// --- privacy helpers ---
assert.strictEqual(p.siteOf('www.bbc.co.uk'), 'bbc.co.uk');
assert.strictEqual(p.siteOf('a.b.example.com'), 'example.com');
assert(p.isTracker('stats.g.doubleclick.net'));
assert(p.isTracker('www.google-analytics.com'));
assert(!p.isTracker('duckduckgo.com'));
assert(!p.isTracker('notdoubleclick.net'));

// --- imported configs: any valid remote allowed, still no scripts, no password files ---
assert.throws(() => v.sanitizeConfig('client\nremote x.example.com 1194\n<connection>\nremote 1.1.1.1\n</connection>', null));
const imp2 = v.sanitizeConfig('client\nremote nl-free-01.protonvpn.net 1194\nauth-user-pass C:\\creds.txt\nup evil.bat', null);
assert(imp2.includes('remote nl-free-01.protonvpn.net 1194'));
assert(!imp2.includes('creds.txt') && !imp2.includes('evil.bat'));
assert.throws(() => v.sanitizeConfig('client\nremote bad;host 1194', null));

// --- encryption round-trip + tamper detection ---
const { _test: s } = require('../src/store');
const crypto = require('crypto');
const key = crypto.randomBytes(32);
const rec = s.encrypt(key, { entries: [{ site: 'x', password: 'p' }] });
assert.deepStrictEqual(s.decrypt(key, rec), { entries: [{ site: 'x', password: 'p' }] });
const tampered = { ...rec, ct: Buffer.from(Buffer.from(rec.ct, 'base64').map((b, i) => (i === 0 ? b ^ 1 : b))).toString('base64') };
assert.throws(() => s.decrypt(key, tampered));
assert.throws(() => s.decrypt(crypto.randomBytes(32), rec));

// --- proxy list parsing + proxy validation ---
const { _test: px } = require('../src/proxy');
assert.deepStrictEqual(px.parse('1.2.3.4:1080\nbad\n999.1.1.1:80\n5.6.7.8:99999\n', 'socks5'), ['socks5://1.2.3.4:1080']);
const route = require('../src/route');
assert(route.validProxy('socks5://10.0.0.1:1080'));
assert(!route.validProxy('socks5://10.0.0.1:1080;direct'));
assert(!route.validProxy('javascript://x:1'));

// --- shredder refuses system locations ---
const { isProtected } = require('../src/shred');
assert(isProtected('C:\\'));
assert(isProtected('C:\\Windows\\System32'));
assert(isProtected(require('os').homedir()));
assert(!isProtected(require('path').join(require('os').homedir(), 'Desktop', 'secret.txt')));

// --- nettools: host validation blocks injection, hash id, crc32, header grading ---
const { _test: nt } = require('../src/nettools');
assert.strictEqual(nt.cleanHost('https://Example.COM:8080/path'), 'example.com');
assert.strictEqual(nt.cleanHost('8.8.8.8'), '8.8.8.8');
assert.throws(() => nt.cleanHost('a.com; rm -rf /'));
assert.throws(() => nt.cleanHost('`whoami`.com'));
assert.throws(() => nt.cleanHost('a b.com'));
assert.throws(() => nt.cleanHost(''));
assert.strictEqual(nt.crc32('123456789'), 'cbf43926'); // known CRC32 test vector
assert.deepStrictEqual(nt.identifyHash('5d41402abc4b2a76b9719d911017c592').possible.includes('MD5'), true);
assert.deepStrictEqual(nt.identifyHash('a'.repeat(64)).possible.includes('SHA-256'), true);
assert.strictEqual(nt.identifyHash('$2b$12$' + 'a'.repeat(53)).possible[0], 'bcrypt');
assert.strictEqual(nt.identifyHash('nothex!!').possible.length, 0);
assert.strictEqual(nt.gradeHeaders(6, 0, []), 'A');
assert.strictEqual(nt.gradeHeaders(0, 7, [{ secure: false, httpOnly: false }]), 'F');
assert(nt.fingerprint({ server: 'nginx', 'x-powered-by': 'PHP/8' }, '<html>wp-content</html>').includes('WordPress'));

// --- SHA3-256: official vectors + cross-check against Node's OpenSSL for many lengths ---
assert.strictEqual(nt.sha3_256(''), 'a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a');
assert.strictEqual(nt.sha3_256('abc'), '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532');
for (const len of [1, 135, 136, 137, 271, 272, 500]) {
  const s = 'x'.repeat(len) + 'é';
  assert.strictEqual(nt.sha3_256(s), crypto.createHash('sha3-256').update(s, 'utf8').digest('hex'), `sha3 len ${len}`);
}

// --- VPN Gate config gets inline login + IPv6 leak protection + server cert check ---
const vg = v.sanitizeConfig('client\ndev tun\nremote 1.2.3.4 443\nauth-user-pass\n<ca>\nAAAA\n</ca>', '1.2.3.4');
assert(vg.includes('<auth-user-pass>') && !/^auth-user-pass$/m.test(vg));
assert(vg.includes('block-ipv6') && vg.includes('redirect-gateway def1 ipv6') && vg.includes('remote-cert-tls server'));
assert(vg.includes('pull-filter ignore "redirect-gateway"'));

// --- Connection Monitor: netstat parsing + direction ---
const { _test: cm } = require('../src/connmon');
const ns = cm.parseNetstat([
  '  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4',
  '  TCP    192.168.178.20:445     192.168.178.33:51022   ESTABLISHED     4',
  '  TCP    192.168.178.20:50311   140.82.121.4:443       ESTABLISHED     9120',
  '  TCP    [::]:135               [::]:0                 LISTENING       1944',
  '  TCP    [fe80::1%12]:5357      [fe80::9%12]:61000     TIME_WAIT       0',
  '  UDP    0.0.0.0:5353           *:*                                    2876',
].join('\n'));
assert.strictEqual(ns.length, 6);
assert.deepStrictEqual([ns[4].lip, ns[4].lport, ns[4].rip], ['fe80::1', 5357, 'fe80::9']);
assert.strictEqual(ns[5].proto, 'UDP');
assert.strictEqual(ns[5].pid, 2876);
const cls = cm.classify(ns);
assert.strictEqual(cls[1].direction, 'incoming'); // someone on the LAN connected to our SMB port
assert.strictEqual(cls[1].scope, 'local network');
assert.strictEqual(cls[2].direction, 'outgoing');
assert.strictEqual(cls[2].scope, 'internet');
assert.strictEqual(cls[0].direction, 'listening');
assert(cm.isPrivate('10.1.2.3') && cm.isPrivate('fd00::1') && !cm.isPrivate('8.8.8.8'));

// --- Packet capture: build a pcapng by hand and decode it ---
const { _test: cap } = require('../src/capture');
const ipv4 = (s) => Buffer.from(s.split('.').map(Number));
function eth(type, payload) { const h = Buffer.alloc(14); h.writeUInt16BE(type, 12); return Buffer.concat([h, payload]); }
function ip4(proto, src, dst, l4) {
  const h = Buffer.alloc(20); h[0] = 0x45; h.writeUInt16BE(20 + l4.length, 2); h[8] = 64; h[9] = proto;
  ipv4(src).copy(h, 12); ipv4(dst).copy(h, 16); return Buffer.concat([h, l4]);
}
function udp(sp, dp, data) { const h = Buffer.alloc(8); h.writeUInt16BE(sp, 0); h.writeUInt16BE(dp, 2); h.writeUInt16BE(8 + data.length, 4); return Buffer.concat([h, data]); }
function tcp(sp, dp, flags, data) { const h = Buffer.alloc(20); h.writeUInt16BE(sp, 0); h.writeUInt16BE(dp, 2); h[12] = 5 << 4; h[13] = flags; return Buffer.concat([h, data]); }
function dnsQuery(name) {
  const hd = Buffer.alloc(12); hd.writeUInt16BE(0x1234, 0); hd.writeUInt16BE(0x0100, 2); hd.writeUInt16BE(1, 4);
  const q = Buffer.concat([...name.split('.').map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)])), Buffer.from([0, 0, 1, 0, 1])]);
  return Buffer.concat([hd, q]);
}
function clientHello(sni) {
  const name = Buffer.from(sni);
  const sniExt = Buffer.alloc(9 + name.length); sniExt.writeUInt16BE(0, 0); sniExt.writeUInt16BE(5 + name.length, 2);
  sniExt.writeUInt16BE(3 + name.length, 4); sniExt[6] = 0; sniExt.writeUInt16BE(name.length, 7); name.copy(sniExt, 9);
  const exts = Buffer.concat([Buffer.from([sniExt.length >> 8, sniExt.length & 255]), sniExt]);
  const body = Buffer.concat([Buffer.from([3, 3]), Buffer.alloc(32), Buffer.from([0]), Buffer.from([0, 2, 0x13, 0x01]), Buffer.from([1, 0]), exts]);
  const hs = Buffer.concat([Buffer.from([1, 0, body.length >> 8, body.length & 255]), body]);
  return Buffer.concat([Buffer.from([0x16, 3, 1, hs.length >> 8, hs.length & 255]), hs]);
}
function block(type, body) {
  const pad = (4 - (body.length % 4)) % 4; const len = 12 + body.length + pad;
  const b = Buffer.alloc(len); b.writeUInt32LE(type, 0); b.writeUInt32LE(len, 4); body.copy(b, 8); b.writeUInt32LE(len, len - 4); return b;
}
function epb(ms, frame) {
  const h = Buffer.alloc(20); const us = BigInt(ms) * 1000n;
  h.writeUInt32LE(0, 0); h.writeUInt32LE(Number(us >> 32n), 4); h.writeUInt32LE(Number(us & 0xffffffffn), 8);
  h.writeUInt32LE(frame.length, 12); h.writeUInt32LE(frame.length, 16); return block(6, Buffer.concat([h, frame]));
}
const shb = (() => { const b = Buffer.alloc(16); b.writeUInt32LE(0x1a2b3c4d, 0); b.writeUInt16LE(1, 4); b.writeBigInt64LE(-1n, 8); return block(0x0a0d0d0a, b); })();
const idb = (() => { const b = Buffer.alloc(8); b.writeUInt16LE(1, 0); b.writeUInt32LE(65535, 4); return block(1, b); })();
const me = '192.168.178.20';
const pcapBuf = Buffer.concat([shb, idb,
  epb(1000, eth(0x0800, ip4(17, me, '192.168.178.1', udp(53001, 53, dnsQuery('example.org'))))),
  epb(1010, eth(0x0800, ip4(6, me, '93.184.215.14', tcp(50000, 443, 0x18, clientHello('secret-site.example'))))),
  epb(1020, eth(0x0800, ip4(6, '203.0.113.9', me, tcp(80, 50001, 0x18, Buffer.from('HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nhi'))))),
  epb(1030, eth(0x0800, ip4(6, me, '203.0.113.9', tcp(50001, 80, 0x18, Buffer.from('GET /path?q=1 HTTP/1.1\r\nHost: plain.example\r\n\r\n'))))),
  epb(1040, eth(0x0800, ip4(6, '198.51.100.7', me, tcp(51515, 445, 0x02, Buffer.alloc(0))))),
]);
const decoded = cap.parsePcapng(pcapBuf).packets.map((p) => cap.decode(p, new Set([me])));
assert.strictEqual(decoded.length, 5);
assert.strictEqual(decoded[0].dns.query, 'example.org');
assert.strictEqual(decoded[0].dir, 'out');
assert.strictEqual(decoded[1].sni, 'secret-site.example');
assert.strictEqual(decoded[2].dir, 'in');
assert.strictEqual(decoded[2].http.kind, 'response');
assert.strictEqual(decoded[3].http.host, 'plain.example');
assert.strictEqual(decoded[4].flags, 'SYN'); // someone trying to connect to our port 445
assert.strictEqual(decoded[4].dport, 445);
assert.strictEqual(Math.round(decoded[1].t - decoded[0].t), 10);
assert.strictEqual(cap.ipv6Str(Buffer.from('20010db8000000000000000000000001', 'hex')), '2001:db8::1');
assert.strictEqual(cap.ipv6Str(Buffer.from('fe800000000000000000000000000000', 'hex')), 'fe80::');
// full analysis groups by remote IP
const os2 = require('os'); const realIfs = os2.networkInterfaces;
os2.networkInterfaces = () => ({ test: [{ address: me }] });
const an = cap.analyse(pcapBuf);
os2.networkInterfaces = realIfs;
assert.strictEqual(an.totalPackets, 5);
assert(an.peers.find((p) => p.ip === '198.51.100.7' && p.packetsIn === 1));
assert.deepStrictEqual(an.sites.map((s) => s.name), ['secret-site.example']);
assert.deepStrictEqual(an.dnsLookups.map((s) => s.name), ['example.org']);
assert.strictEqual(an.http.length, 2);

console.log('All unit checks passed');

// --- weekly privacy report card: one entry per day, changes since the last check ---
{
  const { _test: si } = require('../src/sysinfo');
  const audit = (fw, av) => ({ score: { ok: [fw, av].filter((x) => x === 'ok').length, warn: [fw, av].filter((x) => x === 'warn').length, unknown: 0 }, checks: [{ name: 'Firewall', status: fw }, { name: 'Antivirus', status: av }] });
  const day = 864e5, t0 = Date.UTC(2026, 0, 5, 12);
  let r = si.recordAudit([], audit('ok', 'warn'), t0);
  assert.strictEqual(r.report.pct, 50); assert.strictEqual(r.report.grade, 'D'); assert.deepStrictEqual(r.report.changes, []);
  r = si.recordAudit(r.history, audit('ok', 'ok'), t0 + 7 * day);
  assert.strictEqual(r.history.length, 2); assert.strictEqual(r.report.grade, 'A');
  assert.deepStrictEqual(r.report.changes, [{ name: 'Antivirus', from: 'warn', to: 'ok' }]);
  r = si.recordAudit(r.history, audit('warn', 'ok'), t0 + 7 * day + 3600e3);   // same day replaces that day's entry
  assert.strictEqual(r.history.length, 2); assert.deepStrictEqual(r.report.changes, [{ name: 'Firewall', from: 'ok', to: 'warn' }, { name: 'Antivirus', from: 'warn', to: 'ok' }]);
  let h = []; for (let i = 0; i < 60; i++) h = si.recordAudit(h, audit('ok', 'ok'), t0 + i * day).history;
  assert.strictEqual(h.length, 52);
  console.log('report card ok');
}
