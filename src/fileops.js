'use strict';
// File tools: checksum/verify, password file encryption (AES-256-GCM), and metadata stripping (EXIF/PNG text).
// Everything runs locally on your PC — no file or hash ever leaves the machine.

const crypto = require('crypto');
const fs = require('fs');

// ---------------- checksum ----------------
function hashFile(file, onProgress) {
  return new Promise((resolve, reject) => {
    const algos = ['md5', 'sha1', 'sha256'];
    const h = Object.fromEntries(algos.map((a) => [a, crypto.createHash(a)]));
    let size = 0; try { size = fs.statSync(file).size; } catch (e) { return reject(e); }
    let read = 0;
    const s = fs.createReadStream(file);
    s.on('error', reject);
    s.on('data', (c) => { for (const a of algos) h[a].update(c); read += c.length; if (onProgress && size) onProgress(Math.min(1, read / size)); });
    s.on('end', () => resolve({ file, size, md5: h.md5.digest('hex'), sha1: h.sha1.digest('hex'), sha256: h.sha256.digest('hex') }));
  });
}
function compareHash(hashes, expected) {
  const e = String(expected || '').trim().toLowerCase().replace(/[^0-9a-f]/g, '');
  if (!e) return null;
  for (const a of ['md5', 'sha1', 'sha256']) if (hashes[a].toLowerCase() === e) return { match: true, algo: a.toUpperCase() };
  return { match: false };
}

// ---------------- file encryption (AES-256-GCM, scrypt key) ----------------
const MAGIC = Buffer.from('CRBENC1');
const KDF = { N: 2 ** 15, r: 8, p: 1, maxmem: 256 * 1024 * 1024 };
const MAX_FILE = 500 * 1024 * 1024;
function deriveKey(password, salt) {
  return new Promise((res, rej) => crypto.scrypt(String(password).normalize('NFKC'), salt, 32, KDF, (e, k) => (e ? rej(e) : res(k))));
}
async function encryptFile(file, password, outPath) {
  if (!password || String(password).length < 4) throw new Error('Choose a password of at least 4 characters.');
  if (fs.statSync(file).size > MAX_FILE) throw new Error('File is larger than 500 MB — too big for this tool.');
  const data = fs.readFileSync(file);
  const salt = crypto.randomBytes(16); const iv = crypto.randomBytes(12);
  const key = await deriveKey(password, salt);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(data), c.final()]);
  const tag = c.getAuthTag();
  key.fill(0);
  fs.writeFileSync(outPath, Buffer.concat([MAGIC, salt, iv, tag, ct]));
  return { out: outPath, size: fs.statSync(outPath).size };
}
async function decryptFile(file, password, outPath) {
  const buf = fs.readFileSync(file);
  if (buf.length < 51 || !buf.subarray(0, 7).equals(MAGIC)) throw new Error('This is not a CrbHub-encrypted (.crbenc) file.');
  const salt = buf.subarray(7, 23), iv = buf.subarray(23, 35), tag = buf.subarray(35, 51), ct = buf.subarray(51);
  const key = await deriveKey(password, salt);
  const d = crypto.createDecipheriv('aes-256-gcm', key, iv); d.setAuthTag(tag);
  let pt;
  try { pt = Buffer.concat([d.update(ct), d.final()]); }
  catch { key.fill(0); throw new Error('Wrong password, or the file was altered/corrupted.'); }
  key.fill(0);
  fs.writeFileSync(outPath, pt);
  return { out: outPath, size: pt.length };
}

// ---------------- metadata stripping ----------------
// JPEG: drop EXIF/XMP (APP1=0xE1), Photoshop/IPTC (APP13=0xED) and comments (0xFE). Keep JFIF, ICC and
// Adobe markers so colours are preserved. GPS, camera model, timestamps and author all live in those dropped segments.
function stripJpeg(buf) {
  if (buf[0] !== 0xFF || buf[1] !== 0xD8) throw new Error('Not a JPEG image.');
  const out = [buf.subarray(0, 2)];
  const dropped = [];
  let o = 2;
  while (o + 1 < buf.length) {
    if (buf[o] !== 0xFF) break;
    let marker = buf[o + 1];
    while (marker === 0xFF && o + 1 < buf.length) { o++; marker = buf[o + 1]; }
    if (marker === 0xD9) { out.push(buf.subarray(o, o + 2)); o += 2; break; }
    if (marker === 0xDA) { out.push(buf.subarray(o)); o = buf.length; break; } // SOS: rest is image data
    if (marker >= 0xD0 && marker <= 0xD7) { out.push(buf.subarray(o, o + 2)); o += 2; continue; }
    if (o + 4 > buf.length) break;
    const len = buf.readUInt16BE(o + 2);
    const seg = buf.subarray(o, o + 2 + len);
    if (marker === 0xE1 || marker === 0xED || marker === 0xFE) dropped.push({ marker: marker.toString(16), bytes: seg.length });
    else out.push(seg);
    o += 2 + len;
  }
  return { data: Buffer.concat(out), dropped };
}
function stripPng(buf) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  if (!buf.subarray(0, 8).equals(sig)) throw new Error('Not a PNG image.');
  const out = [buf.subarray(0, 8)];
  const drop = new Set(['tEXt', 'zTXt', 'iTXt', 'eXIf', 'tIME', 'dSIG']);
  const dropped = [];
  let o = 8;
  while (o + 12 <= buf.length) {
    const len = buf.readUInt32BE(o);
    const type = buf.subarray(o + 4, o + 8).toString('latin1');
    const chunk = buf.subarray(o, o + 12 + len);
    if (drop.has(type)) dropped.push({ marker: type, bytes: chunk.length }); else out.push(chunk);
    o += 12 + len;
    if (type === 'IEND') break;
  }
  return { data: Buffer.concat(out), dropped };
}
function stripBuffer(buf) {
  if (buf[0] === 0xFF && buf[1] === 0xD8) return { kind: 'JPEG', ...stripJpeg(buf) };
  if (buf[0] === 0x89 && buf[1] === 0x50) return { kind: 'PNG', ...stripPng(buf) };
  throw new Error('Only JPEG and PNG images are supported.');
}
function stripFile(file, outPath) {
  const buf = fs.readFileSync(file);
  const r = stripBuffer(buf);
  fs.writeFileSync(outPath, r.data);
  return { out: outPath, kind: r.kind, removed: r.dropped, removedBytes: r.dropped.reduce((s, d) => s + d.bytes, 0), before: buf.length, after: r.data.length };
}

module.exports = { hashFile, compareHash, encryptFile, decryptFile, stripFile, _test: { stripJpeg, stripPng, stripBuffer } };
