'use strict';
// NyxHub privacy engine for the built-in browser.
//  - blocks known ad/tracker/telemetry hosts, counts and lists them per tab
//  - HTTPS-only (with per-site "allow insecure" exceptions the user grants)
//  - strips cookies from third-party requests/responses, trims cross-site referers
//  - Do-Not-Track + Global Privacy Control, generic user agent, no client hints leaking "Electron"
//  - fingerprint shield preload, cookie-banner hider, optional kill switch

const path = require('path');
const settings = require('./settings');

const TRACKERS = [
  // ad networks
  'doubleclick.net', 'googlesyndication.com', 'googleadservices.com', 'adservice.google.com',
  'adnxs.com', 'adsrvr.org', 'advertising.com', 'amazon-adsystem.com', 'criteo.com', 'criteo.net',
  'outbrain.com', 'taboola.com', 'pubmatic.com', 'rubiconproject.com', 'openx.net', 'casalemedia.com',
  'smartadserver.com', 'adform.net', 'moatads.com', 'media.net', 'yieldmo.com', 'sharethrough.com',
  'teads.tv', 'zedo.com', 'revcontent.com', 'mgid.com', 'propellerads.com', 'popads.net',
  'adcolony.com', 'applovin.com', 'unityads.unity3d.com', 'bidswitch.net', 'contextweb.com',
  'indexww.com', 'lijit.com', 'sovrn.com', '33across.com', 'triplelift.com', 'gumgum.com',
  'undertone.com', 'spotxchange.com', 'springserve.com', 'adsafeprotected.com', 'doubleverify.com',
  'serving-sys.com', 'flashtalking.com', 'innovid.com', 'yahoo-ads.com', 'ads.yahoo.com',
  'adtechus.com', 'emxdgt.com', 'districtm.io', 'onetag-sys.com', 'smaato.net', 'inmobi.com',
  // analytics & tracking
  'google-analytics.com', 'googletagmanager.com', 'googletagservices.com', 'analytics.google.com',
  'scorecardresearch.com', 'quantserve.com', 'chartbeat.com', 'chartbeat.net', 'hotjar.com',
  'mixpanel.com', 'segment.io', 'segment.com', 'amplitude.com', 'fullstory.com', 'mouseflow.com',
  'crazyegg.com', 'clarity.ms', 'newrelic.com', 'nr-data.net', 'optimizely.com', 'heap.io',
  'kissmetrics.com', 'statcounter.com', 'branch.io', 'appsflyer.com', 'adjust.com', 'kochava.com',
  'bluekai.com', 'krxd.net', 'exelator.com', 'demdex.net', 'omtrdc.net', 'everesttech.net',
  'agkn.com', 'tapad.com', 'rlcdn.com', 'liveramp.com', 'addthis.com', 'sharethis.com',
  'mathtag.com', 'turn.com', 'eyeota.net', 'lotame.com', 'crwdcntrl.net', 'id5-sync.com',
  'parsely.com', 'parse.ly', 'permutive.com', 'permutive.app', 'tiqcdn.com', 'tealiumiq.com',
  'imrworldwide.com', 'cxense.com', 'piano.io', 'tinypass.com',
  'zeotap.com', 'adobedtm.com', 'go-mpulse.net', 'akstat.io', 'speedcurve.com', 'bounceexchange.com',
  'wunderkind.co', 'pippio.com', 'adsymptotic.com', 'intentiq.com', 'sitescout.com', 'dotomi.com',
  // social / platform pixels
  'connect.facebook.net', 'pixel.facebook.com', 'ads-twitter.com', 'analytics.twitter.com',
  'static.ads-twitter.com', 'ads.linkedin.com', 'px.ads.linkedin.com', 'snap.licdn.com',
  'analytics.tiktok.com', 'ads.tiktok.com', 'ct.pinterest.com', 'sc-static.net', 'bat.bing.com',
  'tr.snapchat.com', 'events.redditmedia.com', 'alb.reddit.com',
  // fingerprinting / telemetry
  'fingerprintjs.com', 'fpjs.io', 'iovation.com', 'threatmetrix.com', 'sentry-cdn.com',
  'browser-intake-datadoghq.com', 'rum.browser-intake-datadoghq.com', 'cdn.heapanalytics.com',
];
const TRACKER_SET = new Set(TRACKERS);

const TWO_LEVEL = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.nz', 'co.jp', 'ne.jp',
  'com.br', 'com.mx', 'co.in', 'co.za', 'com.tr', 'com.cn', 'com.hk', 'co.kr', 'com.sg', 'com.ar',
]);

// Cookie/consent banners from the common consent platforms. Hidden with CSS only (nothing is "accepted").
const BANNER_CSS = `
#onetrust-consent-sdk, #onetrust-banner-sdk, .onetrust-pc-dark-filter, #CybotCookiebotDialog,
#CybotCookiebotDialogBodyUnderlay, .qc-cmp2-container, .fc-consent-root, .fc-dialog-overlay,
[id^="sp_message_container"], .sp_veil, #usercentrics-root, #truste-consent-track, .truste_overlay,
#didomi-host, .didomi-popup-backdrop, .cc-window, .cc-banner, #cookie-law-info-bar, .cky-consent-container,
.cky-overlay, #cmpbox, #cmpbox2, .cmp-root, #gdpr-consent-tool-wrapper, #cookiescript_injected,
.osano-cm-window, .termly-styles-root, #iubenda-cs-banner, .evidon-banner, #consent_blackbar,
#ccpa-consent-banner, .cookie-consent-banner, #cookie-banner, .cookie-banner, #cookieConsent,
#gdpr-cookie-message, .js-consent-banner, [aria-label="cookieconsent"] { display: none !important; }
html.sp-message-open, body.sp-message-open, body.didomi-popup-open, body.qc-cmp-ui-showing,
html[class*="cmp-"] , body.modal-open-onetrust { overflow: auto !important; position: static !important; }
`;

const blockedCount = new Map(); // webContentsId -> total blocked (lifetime of the tab)
const site = new Map(); // webContentsId -> { blocked:Set, thirdParty:Set, headers }
const httpAllowed = new Set(); // hosts the user explicitly allowed over plain http
let isProtected = () => true;
// A cancelled main-frame request fires no "load failed" event in the page, so we report it ourselves.
let onMainBlocked = () => {};
function setMainBlockedHandler(fn) { onMainBlocked = fn; }

function hostOf(url) {
  try { return new URL(url).hostname.toLowerCase(); } catch { return ''; }
}

function siteOf(host) {
  if (!host || /^[\d.]+$/.test(host) || host.includes(':')) return host;
  const parts = host.split('.');
  if (parts.length <= 2) return host;
  const lastTwo = parts.slice(-2).join('.');
  return TWO_LEVEL.has(lastTwo) ? parts.slice(-3).join('.') : lastTwo;
}

function isTracker(host) {
  const parts = host.split('.');
  for (let i = 0; i < parts.length - 1; i++) {
    if (TRACKER_SET.has(parts.slice(i).join('.'))) return true;
  }
  return false;
}

function isLocal(host) {
  return host === 'localhost' || host.endsWith('.localhost') || /^127\./.test(host) || host === '[::1]';
}

function isThirdParty(details) {
  if (details.resourceType === 'mainFrame') return false;
  const top = details.webContents ? details.webContents.getURL() : '';
  const topSite = siteOf(hostOf(top));
  if (!topSite) return false;
  return siteOf(hostOf(details.url)) !== topSite;
}

function siteRec(id) {
  if (!site.has(id)) site.set(id, { blocked: new Set(), thirdParty: new Set(), headers: null });
  return site.get(id);
}

function harden(ses, onBlocked, protectedFn) {
  isProtected = protectedFn;
  const chromeMajor = process.versions.chrome.split('.')[0];
  ses.setUserAgent(
    `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${chromeMajor}.0.0.0 Safari/537.36`
  );
  ses.setSpellCheckerEnabled(false);

  const preload = path.join(__dirname, 'fp-shield.js');
  if (typeof ses.registerPreloadScript === 'function') {
    ses.registerPreloadScript({ type: 'frame', id: 'nyx-fp-shield', filePath: preload });
  } else {
    ses.setPreloads([preload]);
  }

  const allowed = new Set(['fullscreen', 'clipboard-sanitized-write']);
  ses.setPermissionRequestHandler((_wc, permission, cb) => cb(allowed.has(permission)));
  ses.setPermissionCheckHandler((_wc, permission) => allowed.has(permission));
  ses.setDevicePermissionHandler(() => false);

  ses.webRequest.onBeforeRequest({ urls: ['<all_urls>'] }, (details, cb) => {
    const s = settings.raw();
    let url;
    try { url = new URL(details.url); } catch { return cb({}); }
    const host = url.hostname.toLowerCase();
    const web = url.protocol === 'http:' || url.protocol === 'https:' || url.protocol === 'ws:' || url.protocol === 'wss:';
    const id = details.webContentsId;

    if (web && details.resourceType === 'mainFrame' && id != null) site.set(id, { blocked: new Set(), thirdParty: new Set(), headers: null });

    // Kill switch applies to web pages only (they carry a webContentsId). The app's own requests
    // (VPN server list, proxy lists, IP checks) must still work, or you could never connect.
    if (web && s.killSwitch && id != null && !isLocal(host) && !isProtected()) {
      if (details.resourceType === 'mainFrame' && id != null) onMainBlocked(id, details.url, 'killswitch');
      return cb({ cancel: true });
    }

    if (web && s.blockTrackers && isTracker(host)) {
      if (details.resourceType === 'mainFrame' && id != null) onMainBlocked(id, details.url, 'tracker');
      if (id != null) {
        const n = (blockedCount.get(id) || 0) + 1;
        blockedCount.set(id, n);
        siteRec(id).blocked.add(host);
        onBlocked(id, n);
      }
      return cb({ cancel: true });
    }

    if (web && id != null && isThirdParty(details)) siteRec(id).thirdParty.add(host);

    if (s.httpsOnly && !isLocal(host) && !httpAllowed.has(host)) {
      if (url.protocol === 'http:' || url.protocol === 'ws:') {
        url.protocol = url.protocol === 'http:' ? 'https:' : 'wss:';
        if (url.port === '80') url.port = '';
        return cb({ redirectURL: url.toString() });
      }
    }
    cb({});
  });

  ses.webRequest.onBeforeSendHeaders({ urls: ['<all_urls>'] }, (details, cb) => {
    const s = settings.raw();
    const h = details.requestHeaders;
    if (s.sendDoNotTrack) {
      h['DNT'] = '1';
      h['Sec-GPC'] = '1';
    }
    // Client hints: make them look like plain Chrome on Windows, no extra detail.
    for (const k of Object.keys(h)) {
      const lk = k.toLowerCase();
      if (lk === 'sec-ch-ua-full-version-list' || lk === 'sec-ch-ua-platform-version' || lk === 'sec-ch-ua-arch' || lk === 'sec-ch-ua-model' || lk === 'sec-ch-ua-bitness') delete h[k];
    }
    if (isThirdParty(details)) {
      if (s.blockThirdPartyCookies) delete h['Cookie'];
      if (h['Referer']) {
        try { h['Referer'] = new URL(h['Referer']).origin + '/'; } catch { delete h['Referer']; }
      }
    }
    if (details.resourceType === 'mainFrame' && details.webContentsId != null) {
      const shown = { ...h };
      if (shown.Cookie) shown.Cookie = `(${shown.Cookie.split(';').length} cookies)`;
      siteRec(details.webContentsId).headers = shown;
    }
    cb({ requestHeaders: h });
  });

  ses.webRequest.onHeadersReceived({ urls: ['<all_urls>'] }, (details, cb) => {
    if (settings.raw().blockThirdPartyCookies && details.responseHeaders && isThirdParty(details)) {
      const headers = { ...details.responseHeaders };
      for (const k of Object.keys(headers)) {
        if (k.toLowerCase() === 'set-cookie') delete headers[k];
      }
      return cb({ responseHeaders: headers });
    }
    cb({});
  });

  ses.on('will-download', (_e, item) => {
    item.setSaveDialogOptions({ title: 'Save download (NyxHub)' });
  });
}

function onPageReady(contents) {
  if (settings.raw().hideCookieBanners) contents.insertCSS(BANNER_CSS, { cssOrigin: 'user' }).catch(() => {});
}

function allowHttp(host) {
  if (!/^[a-z0-9.-]{1,253}$/i.test(host)) throw new Error('Bad host');
  httpAllowed.add(host.toLowerCase());
  return [...httpAllowed];
}

async function siteReport(ses, wcId, url) {
  const rec = site.get(wcId) || { blocked: new Set(), thirdParty: new Set(), headers: null };
  let cookies = [];
  try {
    if (/^https?:/.test(url)) cookies = await ses.cookies.get({ url });
  } catch { /* none */ }
  return {
    url,
    blocked: [...rec.blocked].sort(),
    thirdParty: [...rec.thirdParty].sort(),
    headers: rec.headers || {},
    cookies: cookies.map((c) => ({ name: c.name, domain: c.domain, secure: c.secure, httpOnly: c.httpOnly, session: !!c.session })),
    httpAllowed: [...httpAllowed],
  };
}

async function clearAll(ses) {
  await ses.clearStorageData();
  await ses.clearCache();
  await ses.clearAuthCache();
  await ses.clearHostResolverCache();
  blockedCount.clear();
  site.clear();
  httpAllowed.clear();
  return true;
}

module.exports = { harden, setMainBlockedHandler, onPageReady, allowHttp, siteReport, clearAll, _test: { siteOf, isTracker } };
