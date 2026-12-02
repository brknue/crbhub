'use strict';
// Decides how the Private Browser reaches the internet: direct, Tor, or a proxy.
// Proxies use socks5/http via Chromium: with socks5 even DNS goes through the proxy.

const state = { mode: 'direct', proxy: null, label: 'Direct', meta: null };
const listeners = new Set();

const PROXY_RE = /^(socks5|socks4|http|https):\/\/([A-Za-z0-9.-]{1,253}|\[[0-9a-fA-F:]+\]):(\d{1,5})$/;

function validProxy(url) {
  const m = PROXY_RE.exec(String(url || '').trim());
  return m && Number(m[3]) > 0 && Number(m[3]) < 65536 ? m[0] : null;
}

async function apply(ses, next) {
  if (next.mode === 'direct') {
    await ses.setProxy({ mode: 'direct' });
    Object.assign(state, { mode: 'direct', proxy: null, label: 'Direct', meta: null });
  } else {
    const rule = validProxy(next.proxy);
    if (!rule) throw new Error('Invalid proxy. Use socks5://host:port or http://host:port');
    // No fallback to direct: if the proxy dies, pages fail instead of leaking your IP.
    await ses.setProxy({ mode: 'fixed_servers', proxyRules: rule, proxyBypassRules: '<-loopback>' });
    Object.assign(state, { mode: next.mode, proxy: rule, label: next.label || rule, meta: next.meta || null });
  }
  await ses.closeAllConnections();
  for (const l of listeners) l(get());
  return get();
}

function get() { return { ...state }; }
function isMasked() { return state.mode !== 'direct'; }
function onChange(fn) { listeners.add(fn); }

module.exports = { apply, get, isMasked, onChange, validProxy };
