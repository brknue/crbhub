'use strict';
// CrbHub network & security diagnostic tools (the self-built, Kali-style toolkit).
// EVERYTHING here is read-only reconnaissance a normal user is allowed to run: it connects to a
// target and reads what the target chooses to reveal. There is no exploitation, no flooding, no
// password attacking against live services, no mass targeting. Scans are rate-limited and capped,
// and the UI makes the user confirm they are authorised to test the target.

const net = require('net');
const tls = require('tls');
const dns = require('dns').promises;
const http = require('http');
const https = require('https');
const crypto = require('crypto');
const { execFile } = require('child_process');
const { URL } = require('url');

// ---- input validation (prevents argument injection into system tools) ----
const HOST_RE = /^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/i;

function cleanHost(input) {
  let h = String(input || '').trim();
  if (!h) throw new Error('Enter a host or IP');
  if (h.includes('://')) { try { h = new URL(h).hostname; } catch { /* keep */ } }
  h = h.replace(/^\[|\]$/g, '').replace(/[/\\].*$/, '').replace(/:\d+$/, '');
  if (net.isIP(h)) return h;
  if (!HOST_RE.test(h)) throw new Error('That does not look like a valid host or IP');
  return h.toLowerCase();
}

async function resolveHost(host) {
  if (net.isIP(host)) return host;
  const r = await dns.lookup(host);
  return r.address;
}

// ---- 1. TCP port scanner (connect scan) ----
const COMMON_PORTS = {
  21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3', 111: 'RPC',
  135: 'MS-RPC', 139: 'NetBIOS', 143: 'IMAP', 443: 'HTTPS', 445: 'SMB', 465: 'SMTPS', 587: 'SMTP',
  993: 'IMAPS', 995: 'POP3S', 1080: 'SOCKS', 1433: 'MSSQL', 1521: 'Oracle', 2049: 'NFS', 2082: 'cPanel',
  2083: 'cPanel', 2222: 'SSH-alt', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 5900: 'VNC',
  5985: 'WinRM', 6379: 'Redis', 7001: 'WebLogic', 8000: 'HTTP-alt', 8008: 'HTTP-alt', 8080: 'HTTP-proxy',
  8443: 'HTTPS-alt', 8888: 'HTTP-alt', 9000: 'HTTP-alt', 9200: 'Elasticsearch', 11211: 'Memcached',
  27017: 'MongoDB', 3000: 'Node/Grafana', 5000: 'HTTP/UPnP', 25565: 'Minecraft', 1194: 'OpenVPN',
};
const TOP_PORTS = Object.keys(COMMON_PORTS).map(Number).sort((a, b) => a - b);

function probePort(ip, port, timeout) {
  return new Promise((resolve) => {
    const s = new net.Socket();
    let state = 'closed';
    s.setTimeout(timeout);
    s.once('connect', () => { state = 'open'; s.destroy(); });
    s.once('timeout', () => { state = 'filtered'; s.destroy(); });
    s.once('error', (e) => { state = e.code === 'ECONNREFUSED' ? 'closed' : 'filtered'; });
    s.once('close', () => resolve(state));
    s.connect(port, ip);
  });
}

async function grabBanner(ip, port, timeout) {
  return new Promise((resolve) => {
    const s = new net.Socket();
    let data = '';
    s.setTimeout(timeout);
    s.on('data', (d) => { data += d.toString('latin1'); if (data.length > 512) s.destroy(); });
    const finish = () => { s.destroy(); resolve(data.replace(/[^\x20-\x7e\r\n]/g, '').trim().slice(0, 300)); };
    s.once('timeout', finish);
    s.once('error', () => resolve(''));
    s.once('close', finish);
    s.connect(port, ip, () => {
      if (port === 80 || port === 8080 || port === 8000) s.write('HEAD / HTTP/1.0\r\nHost: ' + ip + '\r\n\r\n');
    });
  });
}

async function portScan({ host, ports, mode = 'top', timeout = 1500, banner = true }, onProgress) {
  const clean = cleanHost(host);
  const ip = await resolveHost(clean);
  let targets;
  if (mode === 'top') targets = TOP_PORTS;
  else if (mode === 'custom' && Array.isArray(ports)) targets = ports.filter((p) => p >= 1 && p <= 65535).slice(0, 2048);
  else if (mode === 'range' && ports) {
    const [a, b] = ports;
    if (b - a > 2048) throw new Error('Range too large (max 2048 ports at once)');
    targets = []; for (let p = a; p <= b; p++) targets.push(p);
  } else targets = TOP_PORTS;
  targets = [...new Set(targets)].filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535);

  const open = [];
  let done = 0;
  const CONC = 64;
  let idx = 0;
  const worker = async () => {
    while (idx < targets.length) {
      const port = targets[idx++];
      const state = await probePort(ip, port, timeout);
      if (state === 'open') {
        const row = { port, state, service: COMMON_PORTS[port] || 'unknown', banner: '' };
        if (banner) row.banner = await grabBanner(ip, port, Math.min(timeout, 1200)).catch(() => '');
        open.push(row);
      }
      done++;
      if (done % 8 === 0 || done === targets.length) onProgress({ done, total: targets.length, open: open.length });
    }
  };
  await Promise.all(Array.from({ length: CONC }, worker));
  open.sort((a, b) => a.port - b.port);
  return { host: clean, ip, scanned: targets.length, open };
}

// ---- 2. ping (system, validated args) ----
function runTool(file, args, timeout = 30000) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout, maxBuffer: 4 * 1024 * 1024 }, (err, stdout, stderr) =>
      resolve({ err, out: (stdout || '') + (stderr ? '\n' + stderr : '') }));
  });
}

async function ping(host, count = 4) {
  const clean = cleanHost(host);
  const n = Math.max(1, Math.min(20, Number(count) || 4));
  const { out } = await runTool('ping.exe', ['-n', String(n), clean], 30000);
  // language-independent: every reply line has "TTL=" and "=NNms" / "<1ms" in any Windows language
  const times = out.split(/\r?\n/).filter((l) => /TTL=/i.test(l)).map((l) => Number((l.match(/[=<]\s?(\d+)\s?ms/i) || [])[1])).filter((n) => !Number.isNaN(n));
  const loss = (out.match(/\((\d+)\s?%/) || [])[1];
  const avg = times.length ? Math.round(times.reduce((a, b) => a + b, 0) / times.length) : null;
  return { host: clean, raw: out.trim(), sent: n, received: times.length, lossPct: loss != null ? Number(loss) : null, minMs: times.length ? Math.min(...times) : null, maxMs: times.length ? Math.max(...times) : null, avgMs: avg, alive: times.length > 0 };
}

// ---- 3. traceroute ----
async function traceroute(host, onProgress) {
  const clean = cleanHost(host);
  return new Promise((resolve) => {
    const hops = [];
    const child = execFile('tracert.exe', ['-d', '-h', '30', '-w', '1500', clean], { windowsHide: true, timeout: 120000, maxBuffer: 4 * 1024 * 1024 });
    let buf = '';
    let silentRun = 0;
    let stoppedEarly = false;
    const parse = (chunk) => {
      buf += chunk;
      const lines = buf.split(/\r?\n/);
      buf = lines.pop();
      for (const line of lines) {
        const m = line.match(/^\s*(\d+)\s+(.*)$/);
        if (!m) continue;
        const times = [...m[2].matchAll(/(\d+)\s*ms|\*/g)].map((x) => (x[0] === '*' ? null : Number(x[1])));
        const ip = (m[2].match(/(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7})\s*$/i) || [])[1] || '*';
        const hop = { hop: Number(m[1]), ip, times: times.filter((t, i) => i < 3) };
        hops.push(hop);
        onProgress(hop);
        // 4 silent hops in a row: the rest of the path (or the target) ignores traceroute.
        // Stop instead of waiting ~4.5 s for each of the remaining hops up to 30.
        silentRun = hop.ip === '*' ? silentRun + 1 : 0;
        if (silentRun >= 4 && !stoppedEarly) { stoppedEarly = true; child.kill(); }
      }
    };
    child.stdout.on('data', (d) => parse(d.toString()));
    child.on('close', () => {
      while (stoppedEarly && hops.length && hops[hops.length - 1].ip === '*') hops.pop();
      resolve({ host: clean, hops, stoppedEarly, reached: hops.some((x) => x.ip === clean) });
    });
    child.on('error', () => resolve({ host: clean, hops, error: 'traceroute unavailable' }));
  });
}

// ---- 4. DNS records ----
async function dnsLookup(host) {
  const clean = cleanHost(host);
  const types = ['A', 'AAAA', 'MX', 'TXT', 'NS', 'CNAME', 'SOA', 'SRV', 'CAA', 'PTR'];
  const records = {};
  await Promise.all(types.map(async (t) => {
    try { records[t] = await dns.resolve(clean, t); } catch { records[t] = []; }
  }));
  let reverse = [];
  if (net.isIP(clean)) { try { reverse = await dns.reverse(clean); } catch { /* none */ } }
  return { host: clean, records, reverse };
}

// ---- 5. WHOIS (port 43) ----
function whoisQuery(server, query, timeout = 10000) {
  return new Promise((resolve, reject) => {
    const s = net.connect(43, server);
    let data = '';
    s.setTimeout(timeout);
    s.once('connect', () => s.write(query + '\r\n'));
    s.on('data', (d) => { data += d.toString('utf8'); if (data.length > 200000) s.destroy(); });
    s.once('timeout', () => { s.destroy(); reject(new Error('WHOIS timed out')); });
    s.once('error', reject);
    s.once('close', () => resolve(data));
  });
}

async function whois(query) {
  const q = String(query || '').trim().toLowerCase();
  if (net.isIP(q)) {
    // ask IANA which regional registry owns this IP (ARIN, RIPE, APNIC, LACNIC, AFRINIC), then ask it
    const iana = await whoisQuery('whois.iana.org', q).catch(() => '');
    const server = (iana.match(/^whois:\s*(\S+)/im) || [])[1] || 'whois.arin.net';
    if (!HOST_RE.test(server)) throw new Error('Bad WHOIS referral');
    const query = server === 'whois.arin.net' ? 'n + ' + q : q;
    const data = await whoisQuery(server, query);
    return { query: q, server, raw: data.trim() };
  }
  const host = cleanHost(q);
  const tld = host.split('.').pop();
  let data = await whoisQuery('whois.iana.org', host).catch(() => '');
  const ref = (data.match(/refer:\s*(\S+)/i) || data.match(/whois:\s*(\S+)/i) || [])[1];
  let server = ref || `whois.nic.${tld}`;
  try {
    const full = await whoisQuery(server, host);
    const ref2 = (full.match(/Registrar WHOIS Server:\s*(\S+)/i) || [])[1];
    if (ref2 && ref2 !== server) {
      const deep = await whoisQuery(ref2, host).catch(() => '');
      if (deep.length > 50) return { query: host, server: ref2, raw: deep.trim() };
    }
    return { query: host, server, raw: full.trim() };
  } catch (e) {
    if (data) return { query: host, server: 'whois.iana.org', raw: data.trim() };
    throw e;
  }
}

// ---- 6. HTTP headers + tech fingerprint ----
function httpHead(targetUrl, ses) {
  return new Promise((resolve, reject) => {
    let u;
    try { u = new URL(/^https?:\/\//i.test(targetUrl) ? targetUrl : 'https://' + targetUrl); } catch { return reject(new Error('Bad URL')); }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return reject(new Error('Only http/https'));
    const lib = u.protocol === 'https:' ? https : http;
    const req = lib.request(u, { method: 'GET', timeout: 12000, headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) CrbHub/2.0', 'Accept-Encoding': 'identity' } }, (res) => {
      let body = '';
      let settled = false;
      const finish = () => {
        if (settled) return;
        settled = true;
        resolve({ status: res.statusCode, statusText: res.statusMessage, httpVersion: res.httpVersion, headers: res.headers, finalUrl: u.href, body: body.slice(0, 65536) });
      };
      // big pages: stop reading after 64 KB but still finish (destroy() fires 'close', not 'end')
      res.on('data', (c) => { body += c; if (body.length > 65536) { finish(); res.destroy(); } });
      res.on('end', finish);
      res.on('close', finish);
      res.on('error', finish);
    });
    req.on('timeout', () => { req.destroy(); reject(new Error('Request timed out')); });
    req.on('error', reject);
    req.end();
  });
}

function fingerprint(h, body) {
  const tech = new Set();
  const add = (x) => x && tech.add(x);
  add(h.server);
  add(h['x-powered-by']);
  if (h['x-aspnet-version']) add('ASP.NET ' + h['x-aspnet-version']);
  if (h['x-generator']) add(h['x-generator']);
  if (/cloudflare/i.test(h.server || '') || h['cf-ray']) add('Cloudflare');
  if (h['x-amz-cf-id'] || /cloudfront/i.test(h.via || '')) add('AWS CloudFront');
  if (/wordpress|wp-content/i.test(body)) add('WordPress');
  if (/Drupal/i.test(body) || h['x-drupal-cache']) add('Drupal');
  if (/Shopify/i.test(body) || h['x-shopify-stage']) add('Shopify');
  if (/_next\/static|__NEXT_DATA__/.test(body)) add('Next.js');
  if (/react/i.test(body) && /data-reactroot|__REACT/.test(body)) add('React');
  if (/ng-version|angular/i.test(body)) add('Angular');
  if (/vue(?:\.runtime)?\.js|data-v-/.test(body)) add('Vue.js');
  if (h['x-jenkins']) add('Jenkins ' + h['x-jenkins']);
  if (/jquery/i.test(body)) add('jQuery');
  return [...tech];
}

const SEC_HEADERS = {
  'strict-transport-security': 'HSTS (forces HTTPS)',
  'content-security-policy': 'Content-Security-Policy (blocks injected scripts)',
  'x-frame-options': 'X-Frame-Options (clickjacking protection)',
  'x-content-type-options': 'X-Content-Type-Options (MIME-sniffing protection)',
  'referrer-policy': 'Referrer-Policy',
  'permissions-policy': 'Permissions-Policy',
  'cross-origin-opener-policy': 'Cross-Origin-Opener-Policy',
};

async function httpInspect(target) {
  const res = await httpHead(target);
  const h = res.headers;
  const present = [], missing = [];
  for (const [k, label] of Object.entries(SEC_HEADERS)) (h[k] ? present : missing).push(label);
  const cookies = (h['set-cookie'] || []).map((c) => {
    const name = c.split('=')[0];
    return { name, secure: /;\s*secure/i.test(c), httpOnly: /;\s*httponly/i.test(c), sameSite: (c.match(/samesite=(\w+)/i) || [])[1] || 'none' };
  });
  return { url: res.finalUrl, status: res.status, statusText: res.statusText, httpVersion: res.httpVersion, headers: h, tech: fingerprint(h, res.body), securityPresent: present, securityMissing: missing, cookies, grade: gradeHeaders(present.length, missing.length, cookies) };
}

function gradeHeaders(present, missing, cookies) {
  let score = present * 14 - missing * 6;
  const insecure = cookies.filter((c) => !c.secure || !c.httpOnly).length;
  score -= insecure * 5;
  score = Math.max(0, Math.min(100, score + 30));
  return score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 50 ? 'C' : score >= 30 ? 'D' : 'F';
}

// ---- 7. TLS/SSL certificate inspector ----
async function tlsInspect(host, port = 443) {
  try { return await tlsConnectOnce(host, port); }
  catch (e) {
    if (/ECONNRESET|EPIPE|ETIMEDOUT/.test(String(e.code || e.message))) {
      await new Promise((r) => setTimeout(r, 600));
      return tlsConnectOnce(host, port); // one retry for a transient reset
    }
    throw e;
  }
}

function tlsConnectOnce(host, port = 443) {
  const clean = cleanHost(host);
  return new Promise((resolve, reject) => {
    const s = tls.connect({ host: clean, port: Number(port) || 443, servername: clean, rejectUnauthorized: false, timeout: 12000 }, () => {
      const cert = s.getPeerCertificate(true);
      const cipher = s.getCipher();
      const protocol = s.getProtocol();
      const now = Date.now();
      const valid = Date.parse(cert.valid_to);
      const chain = [];
      let c = cert, guard = 0;
      while (c && guard++ < 10) {
        chain.push({ subject: c.subject && c.subject.CN, issuer: c.issuer && c.issuer.CN, validTo: c.valid_to });
        if (!c.issuerCertificate || c.issuerCertificate === c) break;
        c = c.issuerCertificate;
      }
      resolve({
        host: clean, port: Number(port) || 443,
        subject: cert.subject, issuer: cert.issuer,
        altNames: cert.subjectaltname ? cert.subjectaltname.replace(/DNS:/g, '').split(', ') : [],
        validFrom: cert.valid_from, validTo: cert.valid_to,
        daysLeft: Math.round((valid - now) / 86400000),
        expired: valid < now,
        serialNumber: cert.serialNumber,
        fingerprint256: cert.fingerprint256,
        bits: cert.bits, pubkeyType: cert.asn1Curve || (cert.modulus ? 'RSA' : cert.pubkey ? 'EC' : ''),
        protocol, cipher: cipher.name, authorized: s.authorized, authError: s.authorizationError ? String(s.authorizationError) : null,
        chain,
      });
      s.end();
    });
    s.once('timeout', () => { s.destroy(); reject(new Error('TLS connection timed out')); });
    s.once('error', reject);
  });
}

// ---- 8. Subdomain / host discovery via DNS (no bruteforce flooding: a modest wordlist) ----
const SUBS = ['www', 'mail', 'ftp', 'webmail', 'smtp', 'pop', 'imap', 'ns1', 'ns2', 'dns', 'vpn', 'remote',
  'admin', 'portal', 'api', 'dev', 'staging', 'stage', 'test', 'qa', 'uat', 'beta', 'app', 'apps', 'web',
  'cdn', 'static', 'assets', 'img', 'images', 'media', 'files', 'download', 'cloud', 'git', 'gitlab',
  'jenkins', 'ci', 'jira', 'confluence', 'wiki', 'docs', 'support', 'help', 'status', 'blog', 'shop',
  'store', 'secure', 'login', 'sso', 'auth', 'id', 'account', 'my', 'dashboard', 'panel', 'cpanel',
  'db', 'mysql', 'sql', 'mongo', 'redis', 'proxy', 'gateway', 'gw', 'router', 'firewall', 'mx', 'mx1',
  'mx2', 'email', 'autodiscover', 'owa', 'exchange', 'lync', 'teams', 'intranet', 'extranet', 'corp',
  'internal', 'local', 'office', 'home', 'host', 'server', 'ns', 'ns3', 'www2', 'm', 'mobile', 'old', 'new'];

async function subdomains(domain, onProgress) {
  const base = cleanHost(domain).replace(/^www\./, '');
  const found = [];
  let done = 0;
  const CONC = 40;
  let idx = 0;
  const worker = async () => {
    while (idx < SUBS.length) {
      const sub = SUBS[idx++];
      const fqdn = `${sub}.${base}`;
      try {
        const addrs = await dns.resolve4(fqdn);
        if (addrs.length) { const row = { host: fqdn, ips: addrs }; found.push(row); onProgress({ done: ++done, total: SUBS.length, found: found.length, hit: row }); continue; }
      } catch { /* try AAAA */ }
      try {
        const a6 = await dns.resolve6(fqdn);
        if (a6.length) { const row = { host: fqdn, ips: a6 }; found.push(row); onProgress({ done: ++done, total: SUBS.length, found: found.length, hit: row }); continue; }
      } catch { /* none */ }
      onProgress({ done: ++done, total: SUBS.length, found: found.length });
    }
  };
  await Promise.all(Array.from({ length: CONC }, worker));
  found.sort((a, b) => a.host.localeCompare(b.host));
  return { domain: base, found };
}

// ---- 9. Hash toolkit ----
const HASH_SIGNATURES = [
  [/^[a-f0-9]{32}$/i, ['MD5', 'NTLM', 'MD4']],
  [/^[a-f0-9]{40}$/i, ['SHA-1', 'RIPEMD-160']],
  [/^[a-f0-9]{56}$/i, ['SHA-224']],
  [/^[a-f0-9]{64}$/i, ['SHA-256', 'SHA3-256', 'BLAKE2s']],
  [/^[a-f0-9]{96}$/i, ['SHA-384']],
  [/^[a-f0-9]{128}$/i, ['SHA-512', 'SHA3-512', 'BLAKE2b']],
  [/^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/, ['bcrypt']],
  [/^\$1\$[./A-Za-z0-9]{0,8}\$[./A-Za-z0-9]{22}$/, ['md5crypt']],
  [/^\$5\$/, ['sha256crypt']],
  [/^\$6\$/, ['sha512crypt']],
  [/^\$argon2(id|i|d)\$/, ['Argon2']],
  [/^[A-Fa-f0-9]{16}$/, ['MySQL<4.1 / CRC']],
  [/^\*[A-F0-9]{40}$/, ['MySQL 4.1+ (SHA1x2)']],
];

function hashText(text, algos) {
  const out = {};
  for (const a of algos) {
    try { out[a] = crypto.createHash(a.replace('-', '').toLowerCase()).update(text, 'utf8').digest('hex'); } catch { /* skip */ }
  }
  return out;
}

// SHA3-256 (Keccak-f[1600], FIPS 202). Electron's BoringSSL has no SHA3, so it's implemented here.
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n, 0x000000000000808bn,
  0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n, 0x000000000000008an, 0x0000000000000088n,
  0x0000000080008009n, 0x000000008000000an, 0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n,
  0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n];
const KECCAK_ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
const M64 = (1n << 64n) - 1n;
const rotl = (x, n) => (n === 0 ? x : ((x << BigInt(n)) | (x >> BigInt(64 - n))) & M64);

function keccakF(s) {
  for (let round = 0; round < 24; round++) {
    const c = [0, 1, 2, 3, 4].map((x) => s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20]);
    for (let x = 0; x < 5; x++) {
      const d = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1);
      for (let y = 0; y < 25; y += 5) s[x + y] ^= d;
    }
    const b = new Array(25);
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(s[x + 5 * y], KECCAK_ROT[x + 5 * y]);
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) s[x + 5 * y] = b[x + 5 * y] ^ (~b[(x + 1) % 5 + 5 * y] & M64 & b[(x + 2) % 5 + 5 * y]);
    s[0] ^= KECCAK_RC[round];
  }
}

function sha3_256(text) {
  const rate = 136;
  const msg = Buffer.from(text, 'utf8');
  const padLen = rate - (msg.length % rate);
  const p = Buffer.concat([msg, Buffer.alloc(padLen)]);
  p[msg.length] ^= 0x06;
  p[p.length - 1] ^= 0x80;
  const s = new Array(25).fill(0n);
  for (let off = 0; off < p.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) s[i] ^= p.readBigUInt64LE(off + i * 8);
    keccakF(s);
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) out.writeBigUInt64LE(s[i], i * 8);
  return out.toString('hex');
}

function oneHash(algo, text) {
  if (algo === 'sha3-256') return sha3_256(text);
  try { return crypto.createHash(algo).update(text, 'utf8').digest('hex'); } catch { return null; }
}

function hashAll(text) {
  const out = {};
  for (const [key, algo] of [['md5', 'md5'], ['sha1', 'sha1'], ['sha256', 'sha256'], ['sha512', 'sha512'], ['sha3_256', 'sha3-256']]) {
    const v = oneHash(algo, text);
    if (v) out[key] = v;
  }
  out.crc32 = crc32(text);
  return out;
}

function crc32(str) {
  let c, crc = 0xffffffff;
  const buf = Buffer.from(str, 'utf8');
  for (let i = 0; i < buf.length; i++) {
    c = (crc ^ buf[i]) & 0xff;
    for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0xedb88320 : c >>> 1;
    crc = (crc >>> 8) ^ c;
  }
  return ((crc ^ 0xffffffff) >>> 0).toString(16).padStart(8, '0');
}

function identifyHash(hash) {
  const h = String(hash || '').trim();
  const matches = [];
  for (const [re, names] of HASH_SIGNATURES) if (re.test(h)) matches.push(...names);
  return { input: h, length: h.length, possible: [...new Set(matches)] };
}

module.exports = {
  portScan, ping, traceroute, dnsLookup, whois, httpInspect, tlsInspect, subdomains,
  hashAll, identifyHash, cleanHost,
  _test: { cleanHost, identifyHash, crc32, fingerprint, gradeHeaders, sha3_256 },
};
