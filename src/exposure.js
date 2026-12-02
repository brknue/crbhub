'use strict';
// "What can the world see about me?" — looks up your public IP identity exactly as websites see it,
// both through the browser's route (VPN/proxy/Tor) and directly (what your other apps reveal).
const { session } = require('electron');

const URL_INFO = 'https://ipwho.is/?fields=ip,success,type,continent,country,country_code,region,city,postal,latitude,longitude,timezone,connection,security';

async function lookup(ses) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 12000);
  try {
    const r = await ses.fetch(URL_INFO, { cache: 'no-store', signal: ctrl.signal });
    const j = await r.json();
    if (!j.success) throw new Error(j.message || 'lookup failed');
    const c = j.connection || {};
    return {
      ip: j.ip,
      ipVersion: j.type,
      country: j.country,
      countryCode: j.country_code,
      region: j.region,
      city: j.city,
      postal: j.postal,
      approxLocation: j.latitude != null ? `${Number(j.latitude).toFixed(2)}, ${Number(j.longitude).toFixed(2)}` : '',
      timezone: j.timezone && j.timezone.id,
      isp: c.isp,
      org: c.org,
      asn: c.asn ? `AS${c.asn}` : '',
      domain: c.domain,
    };
  } finally {
    clearTimeout(t);
  }
}

async function network(browseSes) {
  const direct = session.fromPartition('nyx-direct-probe'); // in-memory, no proxy
  const [viaBrowser, viaDirect] = await Promise.allSettled([lookup(browseSes), lookup(direct)]);
  return {
    browser: viaBrowser.status === 'fulfilled' ? viaBrowser.value : { error: String(viaBrowser.reason && viaBrowser.reason.message) },
    direct: viaDirect.status === 'fulfilled' ? viaDirect.value : { error: String(viaDirect.reason && viaDirect.reason.message) },
  };
}

module.exports = { network };
