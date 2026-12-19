'use strict';
// One settings page for CrbHub and Crimson: CrbHub's own switches, plus the Crimson side
// (open it from here or from the tray; its weekly clean lives in Crimson's Tweak menu).
registerTool({
  id: 'settings', name: 'Settings', icon: '⚙', single: true,
  desc: 'All CrbHub switches in one place, the tray, and Crimson.',
  create(panel, api) {
    const LABELS = {
      closeToTray: ['Keep running in the tray', 'Closing the window hides CrbHub in the tray, where Crimson is one click away.'],
      weeklyReport: ['Weekly privacy report card', 'Re-runs the read-only Security Audit when the last one is a week old and shows what changed.'],
      blockTrackers: ['Block ads & trackers', 'Private Browser'],
      httpsOnly: ['HTTPS-only mode', 'Private Browser'],
      blockThirdPartyCookies: ['Block third-party cookies', 'Private Browser'],
      fingerprintShield: ['Fingerprint shield', 'Private Browser, new pages'],
      hideCookieBanners: ['Hide cookie pop-ups', 'Private Browser'],
      sendDoNotTrack: ['Send Do-Not-Track / GPC', 'Private Browser'],
      killSwitch: ['Kill switch', 'Block the browser when the VPN drops'],
    };
    const box = h('div', {});
    const draw = async () => {
      const s = await window.nyx.settings.get();
      box.replaceChildren(...Object.keys(LABELS).filter((k) => k in s).map((k) => h('label', { class: 'toggle', style: 'display:flex;justify-content:space-between;gap:12px;padding:10px 0;border-bottom:1px solid var(--line, #222)' },
        h('span', {}, h('b', {}, LABELS[k][0]), h('div', { class: 'note' }, LABELS[k][1])),
        h('input', { type: 'checkbox', checked: !!s[k], onchange: async (e) => { await window.nyx.settings.set(k, e.target.checked); api.toast(LABELS[k][0] + (e.target.checked ? ' on' : ' off')); } }))));
    };
    const crimson = h('button', { class: 'btn', onclick: async () => { try { const how = await window.nyx.openCrimson(); api.toast(how === 'app' ? 'Crimson started.' : 'Crimson is not installed here, so its web version opened.'); } catch (e) { api.toast('Could not start Crimson: ' + Cyber.clean(e)); } } }, '◉ Open Crimson');
    panel.append(h('div', { class: 'scroll' },
      h('h1', {}, '⚙ Settings'),
      h('p', { class: 'sub' }, 'CrbHub and Crimson share the tray: right-click the CrbHub icon for both.'),
      h('h2', {}, 'CrbHub'), box,
      h('h2', { style: 'margin-top:20px' }, 'Crimson'),
      h('p', { class: 'note' }, 'Crimson cleans and tweaks Windows. Turn on its weekly clean in Crimson → Processes → Tweak → Weekly clean.'),
      h('div', { class: 'row' }, crimson)));
    draw();
    return { exposure() { return [{ title: 'Settings', rows: [['Stored', 'settings.json in the app folder'], ['Sent online', 'Nothing']] }]; } };
  },
});
