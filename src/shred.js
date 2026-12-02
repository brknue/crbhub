'use strict';
// File Shredder: overwrites file contents several times (random / zeros / random), flushes each pass
// to disk, truncates, renames to a random name (hides the original filename) and deletes.
// Paths come only from the native file picker held in the main process; the UI can't inject paths.

const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');

const CHUNK = 1024 * 1024;
const PROTECTED = [
  process.env.SystemRoot || 'C:\\Windows',
  process.env.ProgramFiles || 'C:\\Program Files',
  process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)',
  process.env.ProgramData || 'C:\\ProgramData',
].map((p) => path.resolve(p).toLowerCase());

function isProtected(p) {
  const r = path.resolve(p).toLowerCase();
  if (r === path.parse(r).root) return true; // drive root
  if (r === path.resolve(os.homedir()).toLowerCase()) return true; // whole user folder
  return PROTECTED.some((pp) => r === pp || r.startsWith(pp + path.sep));
}

async function overwrite(file, size, passes, onBytes) {
  const fh = await fs.promises.open(file, 'r+');
  try {
    const zero = Buffer.alloc(CHUNK);
    for (let pass = 0; pass < passes; pass++) {
      const useZero = pass % 2 === 1;
      for (let off = 0; off < size; off += CHUNK) {
        const n = Math.min(CHUNK, size - off);
        const buf = useZero ? zero.subarray(0, n) : crypto.randomBytes(n);
        await fh.write(buf, 0, n, off);
        onBytes(n);
      }
      await fh.sync();
    }
    await fh.truncate(0);
    await fh.sync();
  } finally {
    await fh.close();
  }
}

async function collect(p, out) {
  const st = await fs.promises.lstat(p);
  if (st.isSymbolicLink()) out.push({ path: p, size: 0, link: true });
  else if (st.isDirectory()) {
    for (const name of await fs.promises.readdir(p)) await collect(path.join(p, name), out);
    out.push({ path: p, size: 0, dir: true });
  } else out.push({ path: p, size: st.size });
}

async function shred(paths, passes, onProgress) {
  passes = Math.max(1, Math.min(7, passes | 0));
  const items = [];
  for (const p of paths) {
    if (isProtected(p)) throw new Error(`Refusing to shred a protected location: ${p}`);
    await collect(p, items);
  }
  const total = items.reduce((s, i) => s + i.size * passes, 0) || 1;
  let done = 0;
  const results = [];
  for (const it of items) {
    try {
      if (it.dir) { await fs.promises.rmdir(it.path); }
      else if (it.link) { await fs.promises.unlink(it.path); }
      else {
        await fs.promises.chmod(it.path, 0o666).catch(() => {});
        await overwrite(it.path, it.size, passes, (n) => { done += n; onProgress(done / total, it.path); });
        const rnd = path.join(path.dirname(it.path), crypto.randomBytes(12).toString('hex'));
        await fs.promises.rename(it.path, rnd);
        await fs.promises.unlink(rnd);
      }
      results.push({ path: it.path, ok: true });
    } catch (e) {
      results.push({ path: it.path, ok: false, error: e.code || e.message });
    }
  }
  onProgress(1, '');
  return results;
}

module.exports = { shred, isProtected };
