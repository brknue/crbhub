'use strict';
// Tools 7 & 8: HTTP Security Inspector and SSL/TLS Certificate Inspector.
Cyber.reconTool({
  id: 'http',
  name: 'HTTP Inspector',
  icon: '🧪',
  desc: 'Read a site\'s HTTP response headers, detect its tech stack, grade its security headers and cookies.',
  placeholder: 'https://example.com',
  authNote: 'I am allowed to inspect this website.',
  async run(url, _o, { out }) {
    const r = await window.nyx.net.http(url);
    out('Response', Cyber.kv([['URL', r.url], ['Status', `${r.status} ${r.statusText}`], ['HTTP version', r.httpVersion], ['Security grade', '']].concat([])));
    out('Security grade', h('div', { class: 'grade grade-' + r.grade }, r.grade));
    if (r.tech.length) out('Technology detected', h('div', { class: 'row' }, r.tech.map((t) => Cyber.badge(t))));
    out('Security headers present', r.securityPresent.length ? h('ul', { class: 'dlist' }, r.securityPresent.map((x) => h('li', {}, '✔ ' + x))) : h('p', { class: 'note' }, 'None'));
    out('Security headers missing', r.securityMissing.length ? h('ul', { class: 'dlist' }, r.securityMissing.map((x) => h('li', { class: 'warn-li' }, '✖ ' + x))) : h('p', { class: 'note' }, 'None — all present 👍'));
    if (r.cookies.length) out('Cookies set', h('ul', { class: 'dlist' }, r.cookies.map((c) =>
      h('li', { class: 'mono' }, `${c.name} — ${c.secure ? 'Secure' : 'NOT Secure'}, ${c.httpOnly ? 'HttpOnly' : 'NOT HttpOnly'}, SameSite=${c.sameSite}`))));
    out('All response headers', Cyber.mono(Object.entries(r.headers).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(', ') : v}`).join('\n')));
    return r;
  },
  summary(r) { return [{ title: 'HTTP: ' + r.url, rows: [['Status', r.status], ['Grade', r.grade], ['Tech', r.tech.join(', ') || '–'], ['Server', r.headers.server || '–'], ['Missing headers', r.securityMissing.length]] }]; },
});

Cyber.reconTool({
  id: 'tls',
  name: 'SSL/TLS Inspector',
  icon: '🔐',
  desc: 'Inspect a server\'s TLS certificate: issuer, validity, expiry, chain, protocol and cipher.',
  placeholder: 'example.com',
  authNote: 'I am allowed to inspect this server\'s certificate.',
  extra(box) {
    const port = h('input', { class: 'field', style: 'width:90px', placeholder: 'port', value: '443' });
    box.append(h('span', { class: 'inline' }, 'Port', port));
    return () => ({ port: +port.value || 443 });
  },
  async run(host, opts, { out }) {
    const r = await window.nyx.net.tls(host, opts.port);
    out('Validity', Cyber.kv([
      ['Host', `${r.host}:${r.port}`],
      ['Trusted chain', r.authorized ? '✔ valid' : '✖ ' + (r.authError || 'not trusted')],
      ['Expires', `${r.validTo} (${r.expired ? 'EXPIRED' : r.daysLeft + ' days left'})`],
      ['Valid from', r.validFrom]]));
    out('Certificate', Cyber.kv([
      ['Subject (CN)', r.subject && r.subject.CN], ['Organisation', r.subject && r.subject.O],
      ['Issuer', r.issuer && r.issuer.CN], ['Issuer org', r.issuer && r.issuer.O],
      ['Key', `${r.pubkeyType || ''} ${r.bits || ''}`.trim()], ['Serial', r.serialNumber]]));
    out('Connection', Cyber.kv([['Protocol', r.protocol], ['Cipher', r.cipher]]));
    if (r.altNames.length) out('Covers these names (SAN)', h('ul', { class: 'dlist' }, r.altNames.map((n) => h('li', { class: 'mono' }, n))));
    if (r.chain.length) out('Certificate chain', h('ul', { class: 'dlist' }, r.chain.map((c, i) => h('li', {}, `${i}. ${c.subject || '?'} — issued by ${c.issuer || '?'}`))));
    out('SHA-256 fingerprint', Cyber.mono(r.fingerprint256));
    return r;
  },
  summary(r) { return [{ title: 'TLS: ' + r.host, rows: [['Issuer', r.issuer && r.issuer.CN], ['Expires', r.validTo], ['Days left', r.daysLeft], ['Protocol', r.protocol], ['Cipher', r.cipher], ['Trusted', r.authorized ? 'yes' : 'no']] }]; },
});
