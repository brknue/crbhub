'use strict';
// Encrypted local storage for the Password Vault and Secure Notes.
// Key derivation: scrypt (N=2^17, r=8, p=1) -> 256-bit key. Cipher: AES-256-GCM (authenticated).
// The master password and key never touch disk; the key is wiped from memory on lock/auto-lock.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const KDF = { N: 2 ** 17, r: 8, p: 1, maxmem: 512 * 1024 * 1024 };
const AUTO_LOCK_MS = 5 * 60 * 1000;

function deriveKey(password, salt, params = KDF) {
  return new Promise((resolve, reject) =>
    crypto.scrypt(String(password).normalize('NFKC'), salt, 32, params, (err, key) => (err ? reject(err) : resolve(key))));
}

function encrypt(key, obj) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(JSON.stringify(obj), 'utf8'), c.final()]);
  return { iv: iv.toString('base64'), tag: c.getAuthTag().toString('base64'), ct: ct.toString('base64') };
}

function decrypt(key, rec) {
  const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(rec.iv, 'base64'));
  d.setAuthTag(Buffer.from(rec.tag, 'base64'));
  const pt = Buffer.concat([d.update(Buffer.from(rec.ct, 'base64')), d.final()]);
  return JSON.parse(pt.toString('utf8'));
}

function atomicWrite(file, text) {
  const tmp = `${file}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, text, { mode: 0o600 });
  fs.renameSync(tmp, file);
}

class SecureStore {
  constructor(dir, name, emptyData, onAutoLock) {
    this.file = path.join(dir, `${name}.nyx`);
    this.empty = emptyData;
    this.key = null;
    this.salt = null;
    this.data = null;
    this.failures = 0;
    this.lockedUntil = 0;
    this.timer = null;
    this.onAutoLock = onAutoLock || (() => {});
  }

  exists() { return fs.existsSync(this.file); }
  isUnlocked() { return !!this.key; }

  touch() {
    clearTimeout(this.timer);
    this.timer = setTimeout(() => { this.lock(); this.onAutoLock(); }, AUTO_LOCK_MS);
  }

  async create(password) {
    if (this.exists()) throw new Error('Already set up');
    if (String(password).length < 8) throw new Error('Master password must be at least 8 characters');
    this.salt = crypto.randomBytes(16);
    this.key = await deriveKey(password, this.salt);
    this.data = JSON.parse(JSON.stringify(this.empty));
    this.persist();
    this.touch();
    return this.data;
  }

  async unlock(password) {
    if (Date.now() < this.lockedUntil) {
      throw new Error(`Too many wrong tries. Wait ${Math.ceil((this.lockedUntil - Date.now()) / 1000)}s`);
    }
    const rec = JSON.parse(fs.readFileSync(this.file, 'utf8'));
    const salt = Buffer.from(rec.salt, 'base64');
    const key = await deriveKey(password, salt, { N: rec.N, r: rec.r, p: rec.p, maxmem: KDF.maxmem });
    try {
      this.data = decrypt(key, rec);
    } catch {
      key.fill(0);
      this.failures++;
      if (this.failures >= 3) this.lockedUntil = Date.now() + Math.min(300000, 2 ** (this.failures - 3) * 15000);
      throw new Error('Wrong password');
    }
    this.failures = 0;
    this.key = key;
    this.salt = salt;
    this.touch();
    return this.data;
  }

  save(data) {
    if (!this.key) throw new Error('Locked');
    this.data = data;
    this.persist();
    this.touch();
    return true;
  }

  persist() {
    const rec = { v: 1, kdf: 'scrypt', N: KDF.N, r: KDF.r, p: KDF.p, salt: this.salt.toString('base64'), ...encrypt(this.key, this.data) };
    atomicWrite(this.file, JSON.stringify(rec));
  }

  lock() {
    clearTimeout(this.timer);
    if (this.key) this.key.fill(0);
    this.key = null;
    this.data = null;
    return true;
  }

  info() {
    let size = 0;
    try { size = fs.statSync(this.file).size; } catch { /* none */ }
    return { exists: this.exists(), unlocked: this.isUnlocked(), file: this.file, size, cipher: 'AES-256-GCM', kdf: `scrypt N=2^17 r=8 p=1`, autoLockMin: AUTO_LOCK_MS / 60000 };
  }
}

module.exports = { SecureStore, _test: { encrypt, decrypt, deriveKey } };
