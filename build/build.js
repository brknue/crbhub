'use strict';
// Packages NyxHub.exe and locks down the Electron binary with fuses:
//  - can't be abused as a plain Node.js runtime (RunAsNode off)
//  - ignores NODE_OPTIONS and --inspect debugging flags (no code injection via env/args)
//  - only loads the app from its own asar archive, verified by an integrity hash
//  - encrypts its cookie store with Windows DPAPI
const path = require('path');
const { packager } = require('@electron/packager');
const { flipFuses, FuseVersion, FuseV1Options } = require('@electron/fuses');

(async () => {
  const root = path.join(__dirname, '..');
  const [outDir] = await packager({
    dir: root,
    name: 'CrbHub',
    platform: 'win32',
    arch: 'x64',
    out: path.join(root, 'dist'),
    overwrite: true,
    asar: true,
    icon: path.join(__dirname, 'icon.ico'),
    ignore: [/^\/dist/, /^\/test/, /^\/build\/(build|make-icon)\.js$/, /^\/README\.md$/],
    win32metadata: { CompanyName: 'CrbHub', FileDescription: 'CrbHub', ProductName: 'CrbHub' },
  });
  await flipFuses(path.join(outDir, 'CrbHub.exe'), {
    version: FuseVersion.V1,
    [FuseV1Options.RunAsNode]: false,
    [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false,
    [FuseV1Options.EnableNodeCliInspectArguments]: false,
    [FuseV1Options.EnableEmbeddedAsarIntegrityValidation]: true,
    [FuseV1Options.OnlyLoadAppFromAsar]: true,
    [FuseV1Options.EnableCookieEncryption]: true,
  });
  console.log('Built and hardened:', outDir);
})().catch((e) => { console.error(e); process.exit(1); });
