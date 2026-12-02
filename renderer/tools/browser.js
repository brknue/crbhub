'use strict';
(() => {
  let engines = null;
  let engineId = 'duckduckgo';
  async function loadEngine() {
    const s = await window.nyx.settings.get();
    engines = s.engines;
    engineId = s.searchEngine;
  }
  const engine = () => (engines && engines[engineId]) || { url: 'https://duckduckgo.com/?q=', home: 'https://duckduckgo.com/', name: 'DuckDuckGo' };

  function toUrl(input) {
    const s = input.trim();
    if (!s) return engine().home;
    if (/^https?:\/\//i.test(s)) return s;
    if (/^localhost(:\d+)?(\/.*)?$/i.test(s)) return 'http://' + s;
    if (/^[\w-]+(\.[\w-]+)+(:\d+)?(\/\S*)?$/.test(s)) return 'https://' + s;
    return engine().url + encodeURIComponent(s);
  }

  const FP_SCRIPT = `(() => {
    let hsh = 0, gl = 'n/a';
    try { const c = document.createElement('canvas'); c.width = 220; c.height = 40; const x = c.getContext('2d');
      x.font = '16px Arial'; x.fillStyle = '#f60'; x.fillRect(10, 5, 60, 20); x.fillStyle = '#069'; x.fillText('NyxHub fp 😀', 4, 22);
      const d = c.toDataURL(); for (let i = 0; i < d.length; i++) hsh = (hsh * 31 + d.charCodeAt(i)) | 0; } catch (e) {}
    try { const g = document.createElement('canvas').getContext('webgl'); const e = g.getExtension('WEBGL_debug_renderer_info');
      gl = g.getParameter(e.UNMASKED_VENDOR_WEBGL) + ' / ' + g.getParameter(e.UNMASKED_RENDERER_WEBGL); } catch (e) {}
    let ls = 'blocked'; try { ls = localStorage.length + ' keys'; } catch (e) {}
    return { ua: navigator.userAgent, platform: navigator.platform, languages: (navigator.languages || []).join(', '),
      cores: navigator.hardwareConcurrency, memory: navigator.deviceMemory, screen: screen.width + 'x' + screen.height + ' @' + devicePixelRatio + 'x',
      window: innerWidth + 'x' + innerHeight, colorDepth: screen.colorDepth, tz: Intl.DateTimeFormat().resolvedOptions().timeZone,
      locale: Intl.DateTimeFormat().resolvedOptions().locale, touch: navigator.maxTouchPoints, cookies: navigator.cookieEnabled,
      dnt: navigator.doNotTrack, gpc: navigator.globalPrivacyControl, webgl: gl, canvas: (hsh >>> 0).toString(16),
      storage: ls, referrer: document.referrer || '(none)', battery: 'getBattery' in navigator ? 'exposed' : 'hidden' };
  })()`;

  const WEBRTC_SCRIPT = `new Promise((resolve) => {
    try {
      const ips = new Set();
      const pc = new RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.l.google.com:19302' }] });
      pc.createDataChannel('x');
      pc.onicecandidate = (e) => {
        if (!e.candidate) { pc.close(); return resolve([...ips]); }
        const m = /([0-9]{1,3}(\\.[0-9]{1,3}){3}|[a-f0-9:]{6,})/i.exec(e.candidate.candidate || '');
        if (m && !/\\.local/i.test(e.candidate.candidate)) ips.add(m[1]);
      };
      pc.createOffer().then((o) => pc.setLocalDescription(o));
      setTimeout(() => { try { pc.close(); } catch(e){} resolve([...ips]); }, 2500);
    } catch (e) { resolve(null); }
  })`;

  registerTool({
    id: 'browser',
    name: 'Private Browser',
    icon: '◎',
    desc: 'Unrestricted private browsing: trackers & fingerprinting blocked, HTTPS-only, encrypted DNS, nothing saved, works over VPN/proxy/Tor.',
    single: false,
    create(panel, api, opts) {
      const addr = h('input', { spellcheck: 'false', placeholder: 'Search or type a URL' });
      const lock = h('span', { class: 'lock', title: 'Connection security' }, 'HTTPS');
      const shield = h('div', { class: 'shield', title: 'Trackers blocked on this page' }, '🛡 0 blocked');
      const progress = h('div', { class: 'progress' });
      const wv = h('webview', { src: 'about:blank', partition: 'nyx-private', webpreferences: 'contextIsolation=yes, sandbox=yes, spellcheck=no' });
      const menu = h('div', { class: 'menu' });
      const findInput = h('input', { class: 'field', placeholder: 'Find in page' });
      const findCount = h('span', { class: 'note' });
      const findbar = h('div', { class: 'findbar' }, '🔍', findInput, findCount,
        h('button', { class: 'btn ghost', onclick: () => find(false) }, '▲'),
        h('button', { class: 'btn ghost', onclick: () => find(true) }, '▼'),
        h('button', { class: 'btn ghost', onclick: () => closeFind() }, '×'));
      const errTitle = h('h1', {}, '');
      const errText = h('p', { class: 'sub' }, '');
      const errBtns = h('div', { class: 'row' });
      const errorPage = h('div', { class: 'errorpage' }, h('div', { class: 'big' }, '⚠'), errTitle, errText, errBtns);

      let wcId = null, blocked = 0, base = 0, lastTotal = 0, editing = false, ready = false, zoom = 0;
      const nav = (fn) => () => { try { fn(); } catch { /* not ready */ } };
      const btn = (label, title, fn) => h('button', { title, onclick: fn }, label);

      panel.append(
        h('div', { class: 'toolbar' },
          btn('◀', 'Back', nav(() => wv.canGoBack() && wv.goBack())),
          btn('▶', 'Forward', nav(() => wv.canGoForward() && wv.goForward())),
          btn('⟳', 'Reload (Ctrl+R)', nav(() => wv.reload())),
          btn('⌂', 'Home', nav(() => go(engine().home))),
          h('div', { class: 'addr' }, lock, addr),
          shield,
          btn('🔍', 'Find in page (Ctrl+F)', () => openFind()),
          btn('⋮', 'Browser & privacy settings', () => toggleMenu())),
        progress, findbar, menu, wv, errorPage);

      function go(url) {
        errorPage.classList.remove('open');
        wv.loadURL(url).catch(() => {});
      }

      addr.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') { go(toUrl(addr.value)); editing = false; wv.focus(); }
        if (e.key === 'Escape') { editing = false; addr.value = safeUrl(); wv.focus(); }
      });
      addr.addEventListener('focus', () => addr.select());
      addr.addEventListener('input', () => { editing = true; });
      const safeUrl = () => { try { return wv.getURL(); } catch { return ''; } };

      wv.addEventListener('dom-ready', () => {
        if (!ready) {
          ready = true;
          wcId = wv.getWebContentsId();
          loadEngine().then(() => go((opts && opts.url) || engine().home));
        }
      });
      wv.addEventListener('did-start-loading', () => { progress.style.width = '60%'; });
      wv.addEventListener('did-stop-loading', () => {
        progress.style.width = '100%';
        setTimeout(() => (progress.style.width = '0'), 300);
        api.refreshDrawer();
      });
      const onNav = (e) => {
        if (e.url === 'about:blank') return;
        if (!editing || e.type === 'did-navigate') { addr.value = e.url; editing = false; }
        const secure = e.url.startsWith('https://');
        lock.textContent = secure ? 'HTTPS' : 'HTTP — not secure';
        lock.className = secure ? 'lock' : 'lock insecure';
        if (e.type === 'did-navigate') { base = lastTotal; blocked = 0; updateShield(); }
        // only a real page (with an HTTP response) hides our error screen; Chromium's own
        // error-page "navigation" has no response and must not close it
        if (e.type === 'did-navigate' && e.httpResponseCode > 0) errorPage.classList.remove('open');
      };
      wv.addEventListener('did-start-navigation', (e) => {
        if (e.isMainFrame && !e.isInPlace && !/^chrome-error:/.test(e.url)) errorPage.classList.remove('open');
      });
      wv.addEventListener('did-navigate', onNav);
      wv.addEventListener('did-navigate-in-page', onNav);
      wv.addEventListener('page-title-updated', (e) => api.setTitle(e.title || 'Browser'));
      wv.addEventListener('found-in-page', (e) => {
        findCount.textContent = e.result.matches ? `${e.result.activeMatchOrdinal}/${e.result.matches}` : 'No matches';
      });
      wv.addEventListener('did-fail-load', async (e) => {
        if (!e.isMainFrame || e.errorCode === -3) return;
        const url = e.validatedURL || '';
        let host = '';
        try { host = new URL(url).hostname; } catch { /* ignore */ }
        const st = await window.nyx.vpn.status();
        const s = await window.nyx.settings.get();
        errTitle.textContent = 'This page could not be loaded';
        errText.textContent = `${host || url} — ${e.errorDescription}`;
        const buttons = [h('button', { class: 'btn', onclick: () => go(url) }, 'Try again')];
        if (s.killSwitch && st.route.mode === 'direct' && !st.tunnelUp) {
          errText.textContent = 'Kill switch is ON and you are not protected, so all traffic is blocked. Connect a VPN, proxy or Tor, or turn the kill switch off in the VPN tab.';
          buttons.push(h('button', { class: 'btn ghost', onclick: () => api.openTool('vpn') }, 'Open VPN'));
        } else if (s.httpsOnly && host && url.startsWith('https://')) {
          errText.textContent += '. The site may not support secure HTTPS. You can open the insecure version for this site only (anything you send could be read by others on the network).';
          buttons.push(h('button', { class: 'btn ghost', onclick: async () => { await window.nyx.privacy.allowHttp(host); go(url.replace(/^https:/, 'http:')); } }, 'Open insecure (http) version'));
        } else if (st.route.mode !== 'direct') {
          errText.textContent += `. You are browsing through ${st.route.label}; it may be slow or offline. Try another location in the VPN tab.`;
        }
        errBtns.replaceChildren(...buttons);
        errorPage.classList.add('open');
      });

      const offMainBlocked = window.nyx.privacy.onMainBlocked(({ wcId: id, url, reason }) => {
        if (id !== wcId) return;
        addr.value = url;
        editing = false;
        errTitle.textContent = reason === 'killswitch' ? 'Blocked by the kill switch' : 'Blocked: known tracker';
        errText.textContent = reason === 'killswitch'
          ? 'You are not protected right now (no VPN, proxy or Tor), so the kill switch stopped this page from loading to keep your real IP hidden.'
          : 'This address belongs to an ad/tracking company, so CrbHub blocked it. You can turn tracker blocking off in ⋮ if you really need it.';
        errBtns.replaceChildren(
          h('button', { class: 'btn', onclick: () => go(url) }, 'Try again'),
          reason === 'killswitch'
            ? h('button', { class: 'btn ghost', onclick: () => api.openTool('vpn') }, 'Open VPN & Proxy')
            : null,
          reason === 'killswitch'
            ? h('button', { class: 'btn ghost', onclick: async () => { await window.nyx.settings.set('killSwitch', false); api.toast('Kill switch off.'); go(url); } }, 'Turn kill switch off')
            : null);
        errorPage.classList.add('open');
      });
      const offBlocked = window.nyx.privacy.onBlocked(({ wcId: id, total }) => {
        if (id === wcId) { lastTotal = total; blocked = Math.max(0, total - base); updateShield(); }
      });
      let routeLabel = '';
      let masked = false;
      function updateShield() {
        shield.textContent = (masked ? `🌐 ${routeLabel} · ` : '🛡 ') + `${blocked} blocked`;
        shield.classList.toggle('tor', masked);
      }
      const refreshRoute = async () => {
        const st = await window.nyx.vpn.status();
        masked = st.route.mode !== 'direct' || st.tunnelUp;
        routeLabel = st.route.mode === 'tor' ? 'Tor' : st.route.mode === 'proxy' ? (st.route.meta ? st.route.meta.cc : 'Proxy') : 'VPN';
        updateShield();
      };
      const offChanged = window.nyx.vpn.onChanged(refreshRoute);
      refreshRoute();

      function openFind() { findbar.classList.add('open'); findInput.focus(); findInput.select(); }
      function closeFind() { findbar.classList.remove('open'); try { wv.stopFindInPage('clearSelection'); } catch { /* ignore */ } findCount.textContent = ''; }
      function find(forward) { if (findInput.value) wv.findInPage(findInput.value, { forward, findNext: true }); }
      findInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') find(!e.shiftKey);
        if (e.key === 'Escape') closeFind();
      });
      findInput.addEventListener('input', () => { if (findInput.value) wv.findInPage(findInput.value); else closeFind(); });

      function setZoom(z) { zoom = Math.max(-5, Math.min(5, z)); wv.setZoomLevel(zoom); api.toast(`Zoom ${Math.round(Math.pow(1.2, zoom) * 100)}%`); }

      async function toggleMenu() {
        if (menu.classList.contains('open')) return menu.classList.remove('open');
        const s = await window.nyx.settings.get();
        const labels = {
          blockTrackers: 'Block ads & trackers',
          httpsOnly: 'HTTPS-only mode',
          blockThirdPartyCookies: 'Block third-party cookies',
          fingerprintShield: 'Fingerprint shield (new pages)',
          hideCookieBanners: 'Hide cookie pop-ups',
          sendDoNotTrack: 'Send Do-Not-Track / GPC',
        };
        const sel = h('select', { class: 'field', onchange: async (e) => { await window.nyx.settings.set('searchEngine', e.target.value); await loadEngine(); api.toast(`Search engine: ${engine().name}`); } },
          Object.entries(s.engines).map(([id, en]) => h('option', { value: id }, en.name)));
        sel.value = s.searchEngine;
        menu.replaceChildren(
          h('label', { class: 'toggle' }, 'Search engine', sel),
          ...Object.keys(labels).map((k) =>
            h('label', { class: 'toggle' }, labels[k],
              h('input', { type: 'checkbox', checked: s[k], onchange: (e) => window.nyx.settings.set(k, e.target.checked) }))),
          h('div', { class: 'toggle' }, 'Zoom',
            h('span', { class: 'inline' },
              h('button', { class: 'btn ghost', onclick: () => setZoom(zoom - 1) }, '−'),
              h('button', { class: 'btn ghost', onclick: () => setZoom(0) }, '100%'),
              h('button', { class: 'btn ghost', onclick: () => setZoom(zoom + 1) }, '+'))),
          h('button', {
            class: 'btn wide',
            onclick: async () => { await window.nyx.privacy.clear(); api.toast('All cookies, cache and site data wiped.'); menu.classList.remove('open'); wv.reload(); },
          }, '🔥 Wipe all browsing data now'),
          h('p', { class: 'note' }, 'Nothing is saved to disk: history, cookies and cache live only in memory and are destroyed when NyxHub closes.'));
        menu.classList.add('open');
      }

      return {
        destroy() { offBlocked(); offMainBlocked(); offChanged(); },
        focus() { if (!addr.value) addr.focus(); },
        shortcut(k) {
          if (k === 'f') openFind();
          else if (k === 'l') { addr.focus(); addr.select(); }
          else if (k === 'r') nav(() => wv.reload())();
          else if (k === '=' || k === '+') setZoom(zoom + 1);
          else if (k === '-') setZoom(zoom - 1);
          else if (k === '0') setZoom(0);
        },
        async exposure() {
          if (!ready || !wcId) return [{ title: 'This page', note: 'Page still loading…' }];
          const url = safeUrl();
          const [rep, fp, rtc] = await Promise.all([
            window.nyx.privacy.siteReport(wcId, url),
            wv.executeJavaScript(FP_SCRIPT).catch(() => null),
            wv.executeJavaScript(WEBRTC_SCRIPT).catch(() => null),
          ]);
          let host = '';
          try { host = new URL(url).hostname; } catch { /* ignore */ }
          const out = [
            { title: `This site: ${host || url}`, rows: [['URL', url], ['Secure (HTTPS)', url.startsWith('https://') ? 'yes' : 'NO'], ['Trackers blocked', rep.blocked.length], ['Other companies contacted', rep.thirdParty.length], ['Cookies stored', rep.cookies.length]] },
            { title: 'Trackers blocked on this page', list: rep.blocked, empty: 'No known trackers tried to load.' },
            { title: 'Other companies this page contacted', list: rep.thirdParty, empty: 'Only the site itself was contacted.', note: 'These third parties received your (masked) IP and the page you are on. Their cookies are stripped.' },
            { title: 'Cookies this site set', list: rep.cookies.map((c) => `${c.name} — ${c.domain}${c.secure ? ' · secure' : ''}${c.httpOnly ? ' · httpOnly' : ''}`), empty: 'No cookies.', note: 'All cookies are deleted when NyxHub closes.' },
          ];
          if (fp) {
            out.push({
              title: 'Your browser fingerprint (as this site sees it)',
              rows: [['User agent', fp.ua], ['Platform', fp.platform], ['Languages', fp.languages], ['CPU cores', fp.cores], ['Memory (GB)', fp.memory],
                ['Screen', fp.screen], ['Window', fp.window], ['Colour depth', fp.colorDepth], ['Time zone', fp.tz], ['Locale', fp.locale],
                ['Touch points', fp.touch], ['Cookies enabled', fp.cookies], ['Do-Not-Track', fp.dnt], ['GPC', fp.gpc], ['Graphics (WebGL)', fp.webgl],
                ['Canvas hash', fp.canvas], ['Local storage', fp.storage], ['Referrer', fp.referrer], ['Battery API', fp.battery]],
              note: 'With the fingerprint shield on, CPU/RAM/GPU are generic and the canvas hash changes every session, so sites cannot recognise you across visits. Screen size and time zone are still visible.',
            });
          }
          out.push({
            title: 'WebRTC IP leak test',
            verdict: rtc && rtc.length ? { ok: false, text: `WebRTC exposed ${rtc.length} IP(s)` } : { ok: true, text: 'No IP leaked through WebRTC' },
            list: rtc || [],
            empty: 'WebRTC revealed no IP addresses — the leak guard is working.',
            note: 'WebRTC can reveal your real IP even behind a VPN. CrbHub forces non-proxied UDP off to prevent this.',
          });
          const hdr = Object.entries(rep.headers || {}).map(([k, v]) => [k, v]);
          if (hdr.length) out.push({ title: 'Headers your browser sent', rows: hdr });
          return out;
        },
      };
    },
  });
})();
