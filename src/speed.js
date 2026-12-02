'use strict';
// Speed test against Cloudflare's public speed endpoints, measured through the same route as the
// Private Browser (so you see your real speed through VPN/proxy/Tor). Time-boxed, not size-boxed.

const BASE = 'https://speed.cloudflare.com';

async function latency(ses, rounds = 12) {
  const times = [];
  for (let i = 0; i < rounds; i++) {
    const t = performance.now();
    const r = await ses.fetch(`${BASE}/__down?bytes=0&r=${Math.random()}`, { cache: 'no-store' });
    await r.arrayBuffer();
    times.push(performance.now() - t);
  }
  times.sort((a, b) => a - b);
  const kept = times.slice(1, -1); // drop best/worst
  const med = kept[Math.floor(kept.length / 2)];
  let jitter = 0;
  for (let i = 1; i < kept.length; i++) jitter += Math.abs(kept[i] - kept[i - 1]);
  return { pingMs: Math.round(med), jitterMs: Math.round(jitter / Math.max(1, kept.length - 1)) };
}

async function download(ses, seconds, onProgress) {
  const ctrl = new AbortController();
  const start = performance.now();
  let bytes = 0;
  const stopAt = start + seconds * 1000;
  const worker = async () => {
    while (performance.now() < stopAt) {
      const r = await ses.fetch(`${BASE}/__down?bytes=50000000&r=${Math.random()}`, { cache: 'no-store', signal: ctrl.signal });
      const reader = r.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        bytes += value.byteLength;
        const el = (performance.now() - start) / 1000;
        onProgress((bytes * 8) / el / 1e6);
        if (performance.now() >= stopAt) { ctrl.abort(); return; }
      }
    }
  };
  await Promise.allSettled([worker(), worker(), worker(), worker()]);
  return (bytes * 8) / ((performance.now() - start) / 1000) / 1e6;
}

async function upload(ses, seconds, onProgress) {
  const chunk = new Uint8Array(2 * 1024 * 1024);
  const start = performance.now();
  const stopAt = start + seconds * 1000;
  let bytes = 0;
  const worker = async () => {
    while (performance.now() < stopAt) {
      const r = await ses.fetch(`${BASE}/__up?r=${Math.random()}`, { method: 'POST', body: chunk, cache: 'no-store' });
      await r.arrayBuffer();
      bytes += chunk.byteLength;
      onProgress((bytes * 8) / ((performance.now() - start) / 1000) / 1e6);
    }
  };
  await Promise.allSettled([worker(), worker(), worker()]);
  return (bytes * 8) / ((performance.now() - start) / 1000) / 1e6;
}

async function run(ses, emit) {
  emit({ phase: 'ping' });
  const lat = await latency(ses);
  emit({ phase: 'ping-done', ...lat });
  const down = await download(ses, 8, (mbps) => emit({ phase: 'download', mbps }));
  emit({ phase: 'download-done', mbps: down });
  const up = await upload(ses, 8, (mbps) => emit({ phase: 'upload', mbps }));
  const result = { ...lat, downMbps: Math.round(down * 10) / 10, upMbps: Math.round(up * 10) / 10, at: Date.now() };
  emit({ phase: 'done', ...result });
  return result;
}

module.exports = { run };
