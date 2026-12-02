'use strict';
// Packet capture: records every packet on your network adapters for N seconds using Windows'
// built-in Packet Monitor (pktmon, needs one admin "Yes" per capture), converts it to pcapng
// (the Wireshark format), and decodes it here: who sent what, how much, on which port, plus the
// readable parts (DNS lookups, HTTPS site names, plain-HTTP requests) and a hex/text view of
// every packet's payload.

const fs = require('fs');
const os = require('os');
const path = require('path');
const net = require('net');
const { execFile } = require('child_process');

const MAX_PACKETS = 50000;
const PAYLOAD_KEEP = 2048; // bytes of payload kept per packet for the hex/text view

// ---------------- running pktmon elevated (one UAC prompt) ----------------
function psQuote(s) { return "'" + String(s).replace(/'/g, "''") + "'"; }

function clampSecs(seconds) { return Math.max(5, Math.min(300, Math.round(Number(seconds) || 20))); }

function buildScript(secs, etl, pcap) {
  // Only fixed commands + app-owned paths + a validated number go into the elevated script.
  return [
    "$ErrorActionPreference = 'Continue'",
    'pktmon stop | Out-Null',
    'pktmon filter remove | Out-Null',
    `pktmon start --capture --comp nics --pkt-size 0 --file-name ${psQuote(etl)} | Out-Null`,
    `Start-Sleep -Seconds ${secs}`,
    'pktmon stop | Out-Null',
    `pktmon etl2pcap ${psQuote(etl)} --out ${psQuote(pcap)} | Out-Null`,
  ].join('; ');
}

function elevatedCapture(seconds, etl, pcap) {
  const secs = clampSecs(seconds);
  const script = buildScript(secs, etl, pcap);
  const encoded = Buffer.from(script, 'utf16le').toString('base64');
  const launcher = `try { Start-Process -FilePath powershell.exe -Verb RunAs -WindowStyle Hidden -Wait -ArgumentList '-NoProfile','-NonInteractive','-EncodedCommand','${encoded}'; 'OK' } catch { 'DENIED: ' + $_.Exception.Message }`;
  return new Promise((resolve) => {
    execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', launcher], { windowsHide: true, timeout: (secs + 120) * 1000 }, (err, stdout) => {
      const out = String(stdout || '').trim();
      resolve({ ok: out.endsWith('OK'), message: out, err });
    });
  });
}

// ---------------- pcapng parser ----------------
function parsePcapng(buf) {
  const packets = [];
  const ifaces = [];
  let off = 0;
  let le = true;
  const u32 = (o) => (le ? buf.readUInt32LE(o) : buf.readUInt32BE(o));
  const u16 = (o) => (le ? buf.readUInt16LE(o) : buf.readUInt16BE(o));
  let truncated = false;
  while (off + 12 <= buf.length) {
    const typeLE = buf.readUInt32LE(off);
    if (typeLE === 0x0a0d0d0a) {
      const magic = buf.readUInt32LE(off + 8);
      le = magic === 0x1a2b3c4d;
      if (!le && buf.readUInt32BE(off + 8) !== 0x1a2b3c4d) throw new Error('Not a pcapng file');
      ifaces.length = 0;
    }
    const type = u32(off);
    const len = u32(off + 4);
    if (len < 12 || off + len > buf.length) break;
    if (type === 1) {
      ifaces.push({ linkType: u16(off + 8), tsResol: 6 });
      // look for if_tsresol option (code 9)
      let o = off + 16;
      while (o + 4 <= off + len - 4) {
        const code = u16(o); const olen = u16(o + 2);
        if (code === 0) break;
        if (code === 9 && olen >= 1) { const v = buf[o + 4]; ifaces[ifaces.length - 1].tsResol = v & 0x80 ? -(v & 0x7f) : v; }
        o += 4 + Math.ceil(olen / 4) * 4;
      }
    } else if (type === 6) {
      if (packets.length >= MAX_PACKETS) { truncated = true; off += len; continue; }
      const ifId = u32(off + 8);
      const tsHigh = u32(off + 12); const tsLow = u32(off + 16);
      const capLen = u32(off + 20); const origLen = u32(off + 24);
      const data = buf.subarray(off + 28, off + 28 + capLen);
      const iface = ifaces[ifId] || { linkType: 1, tsResol: 6 };
      const ticks = tsHigh * 4294967296 + tsLow;
      const ms = iface.tsResol >= 0 ? ticks / Math.pow(10, iface.tsResol - 3) : ticks / Math.pow(2, -iface.tsResol) * 1000;
      packets.push({ t: ms, linkType: iface.linkType, origLen, data });
    }
    off += len;
  }
  return { packets, truncated };
}

// ---------------- protocol decoding ----------------
// RFC 5952 short form: longest run (>=2) of zero groups becomes "::"
function ipv6Str(b) {
  const g = [];
  for (let i = 0; i < 16; i += 2) g.push(b.readUInt16BE(i));
  let bestStart = -1, bestLen = 0;
  for (let i = 0; i < 8;) {
    if (g[i] !== 0) { i++; continue; }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen) { bestStart = i; bestLen = j - i; }
    i = j;
  }
  const hex = g.map((x) => x.toString(16));
  if (bestLen < 2) return hex.join(':');
  return hex.slice(0, bestStart).join(':') + '::' + hex.slice(bestStart + bestLen).join(':');
}

function dnsName(p, o, depth = 0) {
  const labels = [];
  let jumped = false;
  let end = o;
  while (o < p.length && depth < 20) {
    const l = p[o];
    if (l === 0) { o++; break; }
    if ((l & 0xc0) === 0xc0) {
      if (!jumped) end = o + 2;
      o = ((l & 0x3f) << 8) | p[o + 1];
      jumped = true; depth++;
      continue;
    }
    labels.push(p.subarray(o + 1, o + 1 + l).toString('latin1'));
    o += 1 + l;
  }
  return { name: labels.join('.'), end: jumped ? end : o };
}

function parseDns(p) {
  if (p.length < 12) return null;
  const qd = p.readUInt16BE(4);
  const isResp = !!(p[2] & 0x80);
  if (qd < 1 || qd > 10) return null;
  const q = dnsName(p, 12);
  if (!q.name || /[^\x21-\x7e]/.test(q.name)) return null;
  const qtype = q.end + 2 <= p.length ? p.readUInt16BE(q.end) : 0;
  const types = { 1: 'A', 28: 'AAAA', 5: 'CNAME', 15: 'MX', 16: 'TXT', 65: 'HTTPS', 12: 'PTR', 33: 'SRV' };
  const answers = [];
  if (isResp) {
    let o = q.end + 4;
    const an = p.readUInt16BE(6);
    for (let i = 0; i < an && o + 10 < p.length; i++) {
      const n = dnsName(p, o);
      o = n.end;
      const t = p.readUInt16BE(o); const rdlen = p.readUInt16BE(o + 8);
      const rd = p.subarray(o + 10, o + 10 + rdlen);
      if (t === 1 && rdlen === 4) answers.push([...rd].join('.'));
      else if (t === 28 && rdlen === 16) answers.push(ipv6Str(rd));
      else if (t === 5) answers.push(dnsName(p, o + 10).name);
      o += 10 + rdlen;
    }
  }
  return { query: q.name, type: types[qtype] || String(qtype), response: isResp, answers };
}

function parseTlsSni(p) {
  // TLS record: handshake(22), ClientHello(1)
  if (p.length < 43 || p[0] !== 0x16 || p[5] !== 0x01) return null;
  let o = 9 + 2 + 32; // handshake header(4) after record(5) + version + random
  if (o >= p.length) return null;
  o += 1 + p[o]; // session id
  if (o + 2 > p.length) return null;
  o += 2 + p.readUInt16BE(o); // cipher suites
  if (o >= p.length) return null;
  o += 1 + p[o]; // compression
  if (o + 2 > p.length) return null;
  const extEnd = Math.min(p.length, o + 2 + p.readUInt16BE(o));
  o += 2;
  while (o + 4 <= extEnd) {
    const type = p.readUInt16BE(o); const len = p.readUInt16BE(o + 2);
    if (type === 0 && o + 9 <= extEnd) {
      const nameLen = p.readUInt16BE(o + 7);
      const name = p.subarray(o + 9, o + 9 + nameLen).toString('latin1');
      return /^[\w.-]+$/.test(name) ? name : null;
    }
    o += 4 + len;
  }
  return null;
}

function parseHttp(p) {
  const head = p.subarray(0, Math.min(p.length, 1500)).toString('latin1');
  const m = head.match(/^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) (\S+) HTTP\/1\.[01]\r\n/);
  if (m) return { kind: 'request', method: m[1], path: m[2].slice(0, 200), host: ((head.match(/\r\nHost:\s*([^\r\n]+)/i) || [])[1] || '').slice(0, 100) };
  const r = head.match(/^HTTP\/1\.[01] (\d{3}) ([^\r\n]*)/);
  if (r) return { kind: 'response', status: r[1] + ' ' + r[2].slice(0, 60), type: ((head.match(/\r\nContent-Type:\s*([^\r\n]+)/i) || [])[1] || '').slice(0, 60) };
  return null;
}

const TCP_FLAGS = ['FIN', 'SYN', 'RST', 'PSH', 'ACK', 'URG'];
const WELL_KNOWN = { 53: 'DNS', 80: 'HTTP', 443: 'HTTPS', 22: 'SSH', 25: 'SMTP', 123: 'NTP', 67: 'DHCP', 68: 'DHCP', 137: 'NetBIOS', 138: 'NetBIOS', 139: 'NetBIOS', 445: 'SMB', 1900: 'SSDP', 5353: 'mDNS', 5355: 'LLMNR', 3389: 'RDP', 1194: 'OpenVPN', 853: 'DNS-over-TLS', 3478: 'STUN', 993: 'IMAPS', 587: 'SMTP' };

function decode(pkt, localIps) {
  let d = pkt.data;
  const out = { t: pkt.t, len: pkt.origLen, proto: '?', src: '', dst: '', sport: 0, dport: 0, info: '' };
  if (pkt.linkType !== 1 || d.length < 14) { out.proto = `link ${pkt.linkType}`; out.payload = d.subarray(0, PAYLOAD_KEEP); return out; }
  let etherType = d.readUInt16BE(12);
  let o = 14;
  if (etherType === 0x8100 && d.length >= 18) { etherType = d.readUInt16BE(16); o = 18; }
  let l4 = -1;
  let l4Start = 0;
  let l4End = d.length;
  if (etherType === 0x0800 && d.length >= o + 20) {
    const ihl = (d[o] & 0x0f) * 4;
    l4 = d[o + 9];
    out.src = [...d.subarray(o + 12, o + 16)].join('.');
    out.dst = [...d.subarray(o + 16, o + 20)].join('.');
    l4Start = o + ihl;
    l4End = Math.min(d.length, o + d.readUInt16BE(o + 2));
  } else if (etherType === 0x86dd && d.length >= o + 40) {
    l4 = d[o + 6];
    out.src = ipv6Str(d.subarray(o + 8, o + 24));
    out.dst = ipv6Str(d.subarray(o + 24, o + 40));
    l4Start = o + 40;
    l4End = Math.min(d.length, l4Start + d.readUInt16BE(o + 4));
  } else if (etherType === 0x0806) {
    out.proto = 'ARP';
    if (d.length >= o + 28) {
      out.src = [...d.subarray(o + 14, o + 18)].join('.');
      out.dst = [...d.subarray(o + 24, o + 28)].join('.');
      out.info = d.readUInt16BE(o + 6) === 1 ? `Who has ${out.dst}? Tell ${out.src}` : `${out.src} is here`;
    }
    out.payload = Buffer.alloc(0);
    out.dir = 'local';
    return out;
  } else {
    out.proto = `0x${etherType.toString(16)}`;
    out.payload = d.subarray(o, o + PAYLOAD_KEEP);
    return out;
  }

  let payload = Buffer.alloc(0);
  if (l4 === 6 && l4End >= l4Start + 20) {
    out.proto = 'TCP';
    out.sport = d.readUInt16BE(l4Start); out.dport = d.readUInt16BE(l4Start + 2);
    const doff = (d[l4Start + 12] >> 4) * 4;
    const flags = d[l4Start + 13];
    out.flags = TCP_FLAGS.filter((_, i) => flags & (1 << i)).join(',');
    payload = d.subarray(l4Start + doff, l4End);
  } else if (l4 === 17 && l4End >= l4Start + 8) {
    out.proto = 'UDP';
    out.sport = d.readUInt16BE(l4Start); out.dport = d.readUInt16BE(l4Start + 2);
    payload = d.subarray(l4Start + 8, l4End);
  } else if (l4 === 1 || l4 === 58) {
    out.proto = l4 === 1 ? 'ICMP' : 'ICMPv6';
    const ty = d[l4Start];
    out.info = l4 === 1 ? ({ 0: 'Echo reply (ping)', 8: 'Echo request (ping)', 3: 'Destination unreachable', 11: 'Time exceeded (traceroute)' }[ty] || `type ${ty}`)
      : ({ 128: 'Echo request', 129: 'Echo reply', 133: 'Router solicitation', 134: 'Router advertisement', 135: 'Neighbor solicitation', 136: 'Neighbor advertisement', 1: 'Destination unreachable' }[ty] || `type ${ty}`);
    payload = d.subarray(l4Start, l4End);
  } else {
    out.proto = `IP proto ${l4}`;
    payload = d.subarray(l4Start, l4End);
  }
  out.payloadLen = payload.length;
  out.payload = payload.subarray(0, PAYLOAD_KEEP);
  out.service = WELL_KNOWN[out.dport] || WELL_KNOWN[out.sport] || '';

  const isLocalSrc = localIps.has(out.src);
  const isLocalDst = localIps.has(out.dst);
  out.dir = isLocalDst && !isLocalSrc ? 'in' : isLocalSrc && !isLocalDst ? 'out' : 'local';

  // readable extracts
  if (out.proto === 'UDP' && (out.sport === 53 || out.dport === 53 || out.sport === 5353 || out.dport === 5353)) {
    const q = parseDns(payload);
    if (q) { out.dns = q; out.info = q.response ? `DNS answer: ${q.query} → ${q.answers.join(', ') || '(no address)'}` : `DNS lookup: ${q.query} (${q.type})`; }
  } else if (out.proto === 'TCP' && payload.length) {
    const sni = parseTlsSni(payload);
    if (sni) { out.sni = sni; out.info = `HTTPS connection to ${sni} (encrypted)`; }
    const http = !sni && parseHttp(payload);
    if (http) { out.http = http; out.info = http.kind === 'request' ? `HTTP ${http.method} http://${http.host}${http.path}` : `HTTP response ${http.status} ${http.type}`; }
    if (!out.info && (out.service === 'HTTPS' || payload[0] === 0x17)) out.info = `${payload.length} bytes encrypted data`;
  }
  if (!out.info && out.proto === 'TCP') out.info = `[${out.flags}]${out.payloadLen ? ` ${out.payloadLen} bytes` : ''}`;
  if (!out.info && out.proto === 'UDP') out.info = `${out.payloadLen} bytes${out.service ? ` (${out.service})` : ''}`;
  return out;
}

function localAddresses() {
  const set = new Set();
  for (const list of Object.values(os.networkInterfaces())) for (const a of list || []) set.add(a.address.replace(/%.*$/, '').toLowerCase());
  return set;
}

// Analyse a capture: per-remote-IP summary + readable extracts + the packet list.
function analyse(buf) {
  const { packets, truncated } = parsePcapng(buf);
  const localIps = localAddresses();
  const decoded = packets.map((p) => decode(p, localIps));
  // pktmon logs each packet once per NIC component in both directions; drop exact duplicates
  const uniq = [];
  const seenSig = new Set();
  for (const p of decoded) {
    const sig = `${Math.round(p.t)}|${p.src}|${p.dst}|${p.sport}|${p.dport}|${p.len}|${p.payload ? p.payload.subarray(0, 24).toString('hex') : ''}`;
    if (seenSig.has(sig)) continue;
    seenSig.add(sig);
    uniq.push(p);
  }
  const t0 = uniq.length ? uniq[0].t : 0;
  const peers = new Map();
  const dnsLookups = new Map();
  const sites = new Map();
  const http = [];
  for (const p of uniq) {
    p.rel = Math.round(p.t - t0);
    const remote = p.dir === 'in' ? p.src : p.dir === 'out' ? p.dst : '';
    if (remote && net.isIP(remote)) {
      const r = peers.get(remote) || { ip: remote, packetsIn: 0, packetsOut: 0, bytesIn: 0, bytesOut: 0, ports: new Set(), protos: new Set(), names: new Set(), first: p.rel, last: p.rel };
      if (p.dir === 'in') { r.packetsIn++; r.bytesIn += p.len; } else { r.packetsOut++; r.bytesOut += p.len; }
      if (p.sport || p.dport) r.ports.add(p.dir === 'in' ? p.sport : p.dport);
      r.protos.add(p.service || p.proto);
      if (p.sni) r.names.add(p.sni);
      if (p.http && p.http.host) r.names.add(p.http.host);
      r.last = p.rel;
      peers.set(remote, r);
    }
    if (p.dns && !p.dns.response) dnsLookups.set(p.dns.query, (dnsLookups.get(p.dns.query) || 0) + 1);
    if (p.dns && p.dns.response) for (const a of p.dns.answers) { const r = peers.get(a); if (r) r.names.add(p.dns.query); }
    if (p.sni) sites.set(p.sni, (sites.get(p.sni) || 0) + 1);
    if (p.http) http.push({ rel: p.rel, dir: p.dir, ...p.http, src: p.src, dst: p.dst });
  }
  // names learned from DNS answers seen after the connection started
  for (const p of uniq) if (p.dns && p.dns.response) for (const a of p.dns.answers) { const r = peers.get(a); if (r) r.names.add(p.dns.query); }
  return {
    truncated,
    totalPackets: uniq.length,
    bytesIn: uniq.filter((p) => p.dir === 'in').reduce((s, p) => s + p.len, 0),
    bytesOut: uniq.filter((p) => p.dir === 'out').reduce((s, p) => s + p.len, 0),
    durationMs: uniq.length ? Math.round(uniq[uniq.length - 1].t - t0) : 0,
    peers: [...peers.values()].map((r) => ({ ...r, ports: [...r.ports].slice(0, 20), protos: [...r.protos], names: [...r.names].slice(0, 10) }))
      .sort((a, b) => (b.bytesIn + b.bytesOut) - (a.bytesIn + a.bytesOut)),
    dnsLookups: [...dnsLookups.entries()].map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count),
    sites: [...sites.entries()].map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count),
    http: http.slice(0, 500),
    packets: uniq,
  };
}

// ---------------- capture sessions kept in memory + on disk (pcapng) ----------------
const sessions = new Map(); // id -> analysis (with packets)
let busy = false;

async function capture(dir, seconds, onProgress) {
  if (busy) throw new Error('A capture is already running');
  busy = true;
  try {
    fs.mkdirSync(dir, { recursive: true });
    const id = new Date().toISOString().replace(/[:.]/g, '-');
    const etl = path.join(dir, `${id}.etl`);
    const pcap = path.join(dir, `${id}.pcapng`);
    onProgress({ phase: 'asking', seconds });
    const started = Date.now();
    const tick = setInterval(() => onProgress({ phase: 'capturing', elapsed: Math.round((Date.now() - started) / 1000), seconds }), 1000);
    const r = await elevatedCapture(seconds, etl, pcap);
    clearInterval(tick);
    fs.rmSync(etl, { force: true });
    if (!r.ok) throw new Error(/cancel/i.test(r.message) ? 'You said No to the Windows permission prompt, so nothing was captured.' : `Capture failed: ${r.message || (r.err && r.err.message) || 'unknown'}`);
    if (!fs.existsSync(pcap)) throw new Error('Windows Packet Monitor produced no file (was the capture cancelled?).');
    onProgress({ phase: 'decoding' });
    const result = analyse(fs.readFileSync(pcap));
    result.id = id;
    result.file = pcap;
    result.seconds = seconds;
    sessions.set(id, result);
    return summary(result);
  } finally {
    busy = false;
  }
}

function summary(r) {
  const { packets, ...rest } = r;
  return rest;
}

const B64 = (b) => (b ? Buffer.from(b).toString('base64') : '');
function packetPage(id, { filterIp = '', dir = '', text = '', offset = 0, limit = 400 } = {}) {
  const r = sessions.get(id);
  if (!r) throw new Error('Capture not found');
  const q = String(text || '').toLowerCase();
  const list = r.packets.filter((p) =>
    (!filterIp || p.src === filterIp || p.dst === filterIp) &&
    (!dir || p.dir === dir) &&
    (!q || `${p.src} ${p.dst} ${p.proto} ${p.service} ${p.info} ${p.sport} ${p.dport}`.toLowerCase().includes(q)));
  return {
    total: list.length,
    packets: list.slice(offset, offset + Math.min(1000, limit)).map((p, i) => ({
      n: offset + i, rel: p.rel, dir: p.dir, proto: p.proto, service: p.service, src: p.src, sport: p.sport, dst: p.dst, dport: p.dport,
      len: p.len, info: p.info, flags: p.flags, payloadLen: p.payloadLen || 0, payload: B64(p.payload),
    })),
  };
}

function deleteAll(dir) {
  sessions.clear();
  let n = 0;
  if (fs.existsSync(dir)) for (const f of fs.readdirSync(dir)) { if (/\.(pcapng|etl)$/.test(f)) { fs.rmSync(path.join(dir, f), { force: true }); n++; } }
  return n;
}

module.exports = { capture, packetPage, deleteAll, isBusy: () => busy, _test: { buildScript, parsePcapng, decode, analyse, parseDns, parseTlsSni, parseHttp, ipv6Str } };
