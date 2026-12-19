'use strict';
// The only bridge between the UI and the main process. Exposes fixed functions, never raw ipcRenderer.
const { contextBridge, ipcRenderer } = require('electron');

const on = (channel) => (cb) => {
  const listener = (_e, data) => cb(data);
  ipcRenderer.on(channel, listener);
  return () => ipcRenderer.removeListener(channel, listener);
};
const call = (channel) => (...args) => ipcRenderer.invoke(channel, ...args);

contextBridge.exposeInMainWorld('nyx', {
  settings: { get: call('settings:get'), set: call('settings:set') },
  privacy: {
    clear: call('privacy:clear'),
    allowHttp: call('privacy:allow-http'),
    siteReport: call('privacy:site-report'),
    onBlocked: on('privacy:blocked'),
    onMainBlocked: on('browser:main-blocked'),
  },
  vpn: {
    status: call('vpn:status'),
    list: call('vpn:list'),
    connect: call('vpn:connect'),
    disconnect: call('vpn:disconnect'),
    setTor: call('vpn:set-tor'),
    checkIp: call('vpn:check-ip'),
    importConfig: call('vpn:import'),
    setRotation: call('vpn:rotation'),
    rotateNow: call('vpn:rotate-now'),
    onChanged: on('vpn:changed'),
  },
  proxy: {
    find: call('proxy:find'),
    list: call('proxy:list'),
    use: call('proxy:use'),
    custom: call('proxy:custom'),
    onProgress: on('proxy:progress'),
  },
  exposure: { network: call('exposure:network') },
  store: {
    info: call('store:info'),
    create: call('store:create'),
    unlock: call('store:unlock'),
    save: call('store:save'),
    lock: call('store:lock'),
    onLocked: on('store:locked'),
  },
  copy: call('clip:copy'),
  clearClipboard: call('clip:clear'),
  fileops: {
    hash: call('fop:hash'),
    encrypt: call('fop:encrypt'),
    decrypt: call('fop:decrypt'),
    strip: call('fop:strip'),
    onProgress: on('fop:progress'),
  },
  sys: {
    drives: call('sys:drives'),
    lan: call('sys:lan'),
    audit: call('sys:audit'),
    auditHistory: call('sys:audit-history'),
    onLanProgress: on('sys:lan-progress'),
  },
  danger: { wipe: call('danger:wipe') },
  hosts: { status: call('hosts:status'), enable: call('hosts:enable'), disable: call('hosts:disable') },
  breachCheck: call('breach:check'),
  shred: { pick: call('shred:pick'), run: call('shred:run'), onProgress: on('shred:progress') },
  speed: { run: call('speed:run'), onProgress: on('speed:progress') },
  net: {
    portscan: call('net:portscan'),
    ping: call('net:ping'),
    traceroute: call('net:traceroute'),
    dns: call('net:dns'),
    whois: call('net:whois'),
    http: call('net:http'),
    tls: call('net:tls'),
    subdomains: call('net:subdomains'),
    hash: call('net:hash'),
    identify: call('net:identify'),
    onProgress: on('net:progress'),
  },
  conn: {
    start: call('conn:start'),
    stop: call('conn:stop'),
    enrich: call('conn:enrich'),
    onUpdate: on('conn:update'),
    onIncoming: on('conn:incoming'),
  },
  capture: {
    run: call('cap:run'),
    packets: call('cap:packets'),
    deleteAll: call('cap:delete-all'),
    showFile: call('cap:show-file'),
    onProgress: on('cap:progress'),
  },
  panic: call('app:panic'),
  onPanic: on('app:panic-done'),
  openExternal: call('app:open-external'),
  onOpenTab: on('browser:open-tab'),
  onShortcut: on('browser:shortcut'),
  onNotice: on('app:notice'),
  onOpenTool: on('app:open-tool'),
  onTrayPanic: on('tray:panic'),
  openCrimson: call('crimson:open'),
});
