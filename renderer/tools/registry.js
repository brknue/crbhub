'use strict';
// Tool registry. To add a new menu button/tool, create renderer/tools/<name>.js that calls
// registerTool({...}) and add a <script> tag for it in index.html. That's it.
window.NyxTools = [];

// Which group each tool belongs to, for the menu and sidebar.
window.NyxCategories = [
  { name: 'Privacy', ids: ['browser', 'vpn', 'monitor', 'vault', 'notes', 'shredder', 'speed'] },
  { name: 'Cyber Toolkit', ids: ['scan', 'ping', 'trace', 'dns', 'whois', 'subs', 'http', 'tls', 'hash', 'encoder'] },
  { name: 'Secrets & Keys', ids: ['pwgen', 'passphrase', 'pwcheck', 'totp', 'uuid'] },
  { name: 'Utilities', ids: ['json', 'regex', 'diff', 'time', 'unicode', 'eml', 'steg'] },
  { name: 'System & Files', ids: ['checksum', 'filecrypt', 'exif', 'clip', 'lan', 'audit', 'wipe', 'block', 'settings'] },
];

function registerTool(def) {
  // def: { id, name, icon, desc, single, create(panelEl, api) -> { destroy?() } }
  window.NyxTools.push(def);
}

// Safe DOM builder: text is always set with textContent, never parsed as HTML.
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'style') el.style.cssText = v; // CSSOM, allowed by the strict CSP
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'checked' || k === 'disabled' || k === 'value') el[k] = v;
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of children.flat()) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}
