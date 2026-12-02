'use strict';
// Proxy finder: downloads public proxy lists, tests each proxy in an isolated throwaway session
// (real request through it, measures latency, finds its country), keeps only working ones.

const { session } = require('electron');
const netNode = require('net');

const LISTS = {
  socks5: [
    'https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt',
    'https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt',
    'https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt',
    'https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt',
  ],
  http: [
    'https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt',
    'https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt',
    'https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt',
  ],
};
const PROBE_URL = 'https://ipwho.is/?fields=ip,success,country,country_code,city,connection';
const POOL = 48;
let working = [];
let testing = false;

function parse(text, type) {
  const out = new Set();
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*(?:[a-z0-9]+:\/\/)?(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})\s*$/i.exec(line);
    if (m && netNode.isIP(m[1]) === 4 && +m[2] > 0 && +m[2] < 65536) out.add(`${type}://${m[1]}:${m[2]}`);
  }
  return [...out];
}

function shuffle(a) {
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

async function probe(slot, proxy, timeoutMs) {
  const ses = session.fromPartition(`nyx-probe-${slot}`); // in-memory, isolated from the browser
  await ses.setProxy({ mode: 'fixed_servers', proxyRules: proxy });
  await ses.closeAllConnections();
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  const start = performance.now();
  try {
    const r = await ses.fetch(PROBE_URL, { signal: ctrl.signal, cache: 'no-store' });
    const j = await r.json();
    if (!j.success) return null;
    return {
      proxy,
      type: proxy.split(':')[0],
      ip: j.ip,
      country: String(j.country || '?').slice(0, 40),
      cc: /^[A-Z]{2}$/.test(j.country_code) ? j.country_code : '??',
      city: String(j.city || '').slice(0, 40),
      isp: String((j.connection && (j.connection.isp || j.connection.org)) || '').slice(0, 60),
      latencyMs: Math.round(performance.now() - start),
      checkedAt: Date.now(),
    };
  } catch {
    return null;
  } finally {
    clearTimeout(t);
    await ses.clearStorageData().catch(() => {});
  }
}

async function findWorking(fetchSes, { type = 'socks5', max = 700 } = {}, onProgress) {
  if (testing) throw new Error('Already testing proxies');
  testing = true;
  try {
    let candidates = [];
    for (const url of LISTS[type] || LISTS.socks5) {
      try {
        const r = await fetchSes.fetch(url, { cache: 'no-store' });
        if (r.ok) candidates.push(...parse(await r.text(), type));
      } catch { /* try next list */ }
    }
    candidates = shuffle([...new Set(candidates)]).slice(0, max);
    if (!candidates.length) throw new Error('Could not download any proxy list');
    const found = [];
    let done = 0;
    let idx = 0;
    const worker = async (slot) => {
      while (idx < candidates.length) {
        const p = candidates[idx++];
        const res = await probe(slot, p, 7000);
        done++;
        if (res) found.push(res);
        onProgress({ done, total: candidates.length, found: found.length });
      }
    };
    await Promise.all(Array.from({ length: POOL }, (_, i) => worker(i)));
    found.sort((a, b) => a.latencyMs - b.latencyMs);
    // keep previously-working ones of the other type too
    working = [...found, ...working.filter((w) => w.type !== type)].slice(0, 300);
    return working;
  } finally {
    testing = false;
  }
}

function list() { return working; }
function get(proxy) { return working.find((w) => w.proxy === proxy) || null; }
function remove(proxy) { working = working.filter((w) => w.proxy !== proxy); }

module.exports = { findWorking, list, get, remove, probe, _test: { parse } };
