'use strict';
// Non-secret preferences (search engine, toggles). Stored as plain JSON in the app data folder.
const fs = require('fs');
const path = require('path');

const DEFAULTS = {
  searchEngine: 'duckduckgo',
  blockTrackers: true,
  httpsOnly: true,
  blockThirdPartyCookies: true,
  sendDoNotTrack: true,
  fingerprintShield: true,
  hideCookieBanners: true,
  killSwitch: false,
  closeToTray: false,   // closing the window keeps CrbHub in the tray (with Crimson in its menu)
  weeklyReport: true,   // re-run the security audit when the last one is a week old
};
const SEARCH_ENGINES = {
  duckduckgo: { name: 'DuckDuckGo', url: 'https://duckduckgo.com/?q=', home: 'https://duckduckgo.com/' },
  brave: { name: 'Brave Search', url: 'https://search.brave.com/search?q=', home: 'https://search.brave.com/' },
  startpage: { name: 'Startpage', url: 'https://www.startpage.com/do/search?q=', home: 'https://www.startpage.com/' },
  mullvad: { name: 'Mullvad Leta', url: 'https://leta.mullvad.net/search?q=', home: 'https://leta.mullvad.net/' },
  mojeek: { name: 'Mojeek', url: 'https://www.mojeek.com/search?q=', home: 'https://www.mojeek.com/' },
};

let file = null;
let data = { ...DEFAULTS };

function load(dir) {
  file = path.join(dir, 'settings.json');
  try {
    const saved = JSON.parse(fs.readFileSync(file, 'utf8'));
    for (const k of Object.keys(DEFAULTS)) {
      if (typeof saved[k] === typeof DEFAULTS[k]) data[k] = saved[k];
    }
    if (!SEARCH_ENGINES[data.searchEngine]) data.searchEngine = DEFAULTS.searchEngine;
  } catch { /* first run */ }
  return data;
}

function get() { return { ...data, engines: SEARCH_ENGINES }; }

function set(key, value) {
  if (!(key in DEFAULTS)) throw new Error('Unknown setting');
  if (key === 'searchEngine') {
    if (!SEARCH_ENGINES[value]) throw new Error('Unknown search engine');
    data[key] = value;
  } else data[key] = !!value;
  if (file) fs.writeFileSync(file, JSON.stringify(data, null, 2));
  return get();
}

module.exports = { load, get, set, raw: () => data };
