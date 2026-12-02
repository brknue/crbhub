'use strict';
// Tools 4, 5, 6: DNS Lookup, WHOIS, Subdomain Finder.
Cyber.reconTool({
  id: 'dns',
  name: 'DNS Lookup',
  icon: '🔎',
  desc: 'Resolve every DNS record type for a domain: A, AAAA, MX, TXT, NS, CNAME, SOA, SRV, CAA.',
  placeholder: 'example.com',
  authNote: 'DNS lookups are public; I understand this queries public records.',
  async run(host, _o, { out }) {
    const r = await window.nyx.net.dns(host);
    const order = ['A', 'AAAA', 'MX', 'NS', 'CNAME', 'TXT', 'SOA', 'SRV', 'CAA', 'PTR'];
    let any = false;
    for (const t of order) {
      const recs = r.records[t];
      if (!recs || !recs.length) continue;
      any = true;
      const fmt = (rec) => {
        if (Array.isArray(rec)) return rec.join(''); // TXT chunks
        if (typeof rec !== 'object') return String(rec);
        if (t === 'MX') return `${rec.priority}  ${rec.exchange || '(null MX — domain accepts no mail)'}`;
        if (t === 'SOA') return `primary ${rec.nsname} · admin ${rec.hostmaster} · serial ${rec.serial} · refresh ${rec.refresh}s · ttl ${rec.minttl}s`;
        if (t === 'SRV') return `${rec.priority} ${rec.weight} ${rec.port} ${rec.name}`;
        if (t === 'CAA') return `${rec.critical} ${Object.keys(rec).filter((k) => k !== 'critical').map((k) => `${k} "${rec[k]}"`).join(' ')}`;
        return JSON.stringify(rec);
      };
      const items = recs.map(fmt);
      out(t + ' record' + (items.length > 1 ? 's' : ''), h('ul', { class: 'dlist' }, items.map((x) => h('li', { class: 'mono' }, x))));
    }
    if (r.reverse && r.reverse.length) out('Reverse DNS (PTR)', h('ul', { class: 'dlist' }, r.reverse.map((x) => h('li', { class: 'mono' }, x))));
    if (!any) out('Result', h('p', { class: 'note' }, 'No records found.'));
    return r;
  },
  summary(r) { return [{ title: 'DNS: ' + r.host, rows: Object.entries(r.records).filter(([, v]) => v.length).map(([k, v]) => [k, v.map((x) => typeof x === 'object' ? (x.exchange || x.value || JSON.stringify(x)) : x).join(', ')]) }]; },
});

Cyber.reconTool({
  id: 'whois',
  name: 'WHOIS',
  icon: '📇',
  desc: 'Look up domain or IP registration: owner, registrar, dates, name servers.',
  placeholder: 'example.com or 8.8.8.8',
  authNote: 'WHOIS is public registration data; I understand this is a public lookup.',
  async run(query, _o, { out }) {
    const r = await window.nyx.net.whois(query);
    const fields = {};
    for (const line of r.raw.split(/\r?\n/)) {
      const m = line.match(/^\s*([A-Za-z][\w .\/-]{1,40}):\s*(.+?)\s*$/);
      if (m && m[2] && !/^https?:/.test(m[2])) { const k = m[1].trim(); if (!fields[k]) fields[k] = m[2].trim(); }
    }
    const pick = (names) => { for (const n of names) for (const k of Object.keys(fields)) if (k.toLowerCase() === n) return fields[k]; return ''; };
    out('Summary', Cyber.kv([
      ['Server', r.server],
      ['Registrar', pick(['registrar'])],
      ['Created', pick(['creation date', 'created', 'registered on'])],
      ['Expires', pick(['registry expiry date', 'expiry date', 'expires', 'expiration date'])],
      ['Updated', pick(['updated date', 'last updated'])],
      ['Organisation', pick(['registrant organization', 'orgname', 'organisation', 'org'])],
      ['Country', pick(['registrant country', 'country'])],
      ['Name servers', Object.keys(fields).filter((k) => /name server/i.test(k)).map((k) => fields[k]).join(', ')]]));
    out('Full WHOIS record', Cyber.mono(r.raw));
    return r;
  },
  summary(r) { return [{ title: 'WHOIS: ' + r.query, rows: [['Server', r.server], ['Bytes', r.raw.length]], note: 'Full record is in the tool.' }]; },
});

Cyber.reconTool({
  id: 'subs',
  name: 'Subdomain Finder',
  icon: '🌿',
  desc: 'Discover live subdomains of a domain by resolving a focused wordlist against DNS.',
  placeholder: 'example.com',
  authNote: 'I am authorised to enumerate this domain (I own it or have permission).',
  async run(domain, _o, { out, status }) {
    const tbody = h('tbody');
    out('Live subdomains', h('table', {}, h('thead', {}, h('tr', {}, ['Subdomain', 'Resolves to'].map((t) => h('th', {}, t)))), tbody));
    const off = window.nyx.net.onProgress((p) => {
      if (p.job !== 'subdomains') return;
      status.textContent = `Resolving… ${p.done}/${p.total}, ${p.found} found`;
      if (p.hit) tbody.append(h('tr', { class: 'srv' }, h('td', {}, h('b', {}, p.hit.host)), h('td', { class: 'mono' }, p.hit.ips.join(', '))));
    });
    try {
      const r = await window.nyx.net.subdomains(domain);
      if (!r.found.length) out('Result', h('p', { class: 'note' }, 'No common subdomains resolved.'));
      return r;
    } finally { off(); }
  },
  summary(r) { return [{ title: 'Subdomains: ' + r.domain, rows: [['Found', r.found.length]], note: r.found.map((f) => f.host).join(', ') }]; },
});
