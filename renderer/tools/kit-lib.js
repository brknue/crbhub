'use strict';
// Shared pure-JS crypto + helpers for the offline tools. No Web Crypto dependency, so it works
// the same on file:// and is testable under Node. Everything here runs locally — nothing leaves the PC.
const Kit = (() => {
  // ---- SHA-1 (RFC 3174) over a byte array -> Uint8Array(20) ----
  function sha1(bytes) {
    const ml = bytes.length * 8;
    const total = (bytes.length + 1 + 8 + 63) & ~63;
    const msg = new Uint8Array(total);
    msg.set(bytes);
    msg[bytes.length] = 0x80;
    const dv = new DataView(msg.buffer);
    dv.setUint32(total - 4, ml >>> 0, false);
    dv.setUint32(total - 8, Math.floor(ml / 0x100000000), false);
    let h0 = 0x67452301, h1 = 0xEFCDAB89, h2 = 0x98BADCFE, h3 = 0x10325476, h4 = 0xC3D2E1F0;
    const w = new Int32Array(80);
    for (let i = 0; i < total; i += 64) {
      for (let j = 0; j < 16; j++) w[j] = dv.getUint32(i + j * 4, false);
      for (let j = 16; j < 80; j++) { const v = w[j - 3] ^ w[j - 8] ^ w[j - 14] ^ w[j - 16]; w[j] = (v << 1) | (v >>> 31); }
      let a = h0, b = h1, c = h2, d = h3, e = h4;
      for (let j = 0; j < 80; j++) {
        let f, k;
        if (j < 20) { f = (b & c) | (~b & d); k = 0x5A827999; }
        else if (j < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
        else if (j < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
        else { f = b ^ c ^ d; k = 0xCA62C1D6; }
        const t = (((a << 5) | (a >>> 27)) + f + e + k + w[j]) | 0;
        e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = t;
      }
      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0; h4 = (h4 + e) | 0;
    }
    const out = new Uint8Array(20);
    new DataView(out.buffer).setUint32(0, h0 >>> 0, false);
    new DataView(out.buffer).setUint32(4, h1 >>> 0, false);
    new DataView(out.buffer).setUint32(8, h2 >>> 0, false);
    new DataView(out.buffer).setUint32(12, h3 >>> 0, false);
    new DataView(out.buffer).setUint32(16, h4 >>> 0, false);
    return out;
  }

  function concat(a, b) { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; }

  // ---- HMAC-SHA1 (RFC 2104) ----
  function hmacSha1(key, msg) {
    const B = 64;
    if (key.length > B) key = sha1(key);
    const k = new Uint8Array(B); k.set(key);
    const ipad = new Uint8Array(B), opad = new Uint8Array(B);
    for (let i = 0; i < B; i++) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }
    return sha1(concat(opad, sha1(concat(ipad, msg))));
  }

  // ---- Base32 decode (RFC 4648), tolerant of spaces/case/padding ----
  function base32Decode(s) {
    const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    s = String(s).replace(/=+$/, '').replace(/\s+/g, '').toUpperCase();
    let bits = 0, val = 0; const out = [];
    for (const ch of s) {
      const idx = A.indexOf(ch);
      if (idx < 0) continue;
      val = (val << 5) | idx; bits += 5;
      if (bits >= 8) { out.push((val >>> (bits - 8)) & 0xff); bits -= 8; }
    }
    return Uint8Array.from(out);
  }

  // ---- TOTP (RFC 6238) ----
  function totp(secretB32, opts = {}) {
    const step = opts.step || 30, digits = opts.digits || 6, t = opts.t != null ? opts.t : Date.now();
    const key = base32Decode(secretB32);
    if (!key.length) throw new Error('Not a valid base32 secret.');
    let counter = Math.floor((t / 1000) / step);
    const cb = new Uint8Array(8);
    for (let i = 7; i >= 0; i--) { cb[i] = counter & 0xff; counter = Math.floor(counter / 256); }
    const hmac = hmacSha1(key, cb);
    const off = hmac[19] & 0xf;
    const bin = ((hmac[off] & 0x7f) << 24) | ((hmac[off + 1] & 0xff) << 16) | ((hmac[off + 2] & 0xff) << 8) | (hmac[off + 3] & 0xff);
    return String(bin % (10 ** digits)).padStart(digits, '0');
  }

  // ---- cryptographically-strong random helpers ----
  const g = (typeof window !== 'undefined' && window.crypto) || (typeof globalThis !== 'undefined' && globalThis.crypto);
  function randBytes(n) { const a = new Uint8Array(n); g.getRandomValues(a); return a; }
  // Unbiased index in [0, n) via rejection sampling.
  function randInt(n) {
    const max = Math.floor(0x100000000 / n) * n;
    const a = new Uint32Array(1);
    let x; do { g.getRandomValues(a); x = a[0]; } while (x >= max);
    return x % n;
  }
  function pick(arr) { return arr[randInt(arr.length)]; }
  function shuffle(arr) { for (let i = arr.length - 1; i > 0; i--) { const j = randInt(i + 1);[arr[i], arr[j]] = [arr[j], arr[i]]; } return arr; }

  // ---- password entropy (bits) given the character pool actually used ----
  function entropyBits(len, poolSize) { return len > 0 && poolSize > 1 ? +(len * Math.log2(poolSize)).toFixed(1) : 0; }
  function crackTime(bits) {
    // conservative offline attacker: 1e11 guesses/sec, average = half the space
    const seconds = (2 ** bits) / 2 / 1e11;
    const units = [['years', 31557600], ['days', 86400], ['hours', 3600], ['minutes', 60], ['seconds', 1]];
    if (seconds < 1) return 'instant';
    if (seconds > 31557600 * 1e6) return 'practically forever';
    for (const [name, s] of units) { if (seconds >= s) { const v = seconds / s; return (v >= 100 ? Math.round(v) : v.toFixed(1)) + ' ' + name; } }
    return 'instant';
  }

  // ~400 common, unambiguous English words for memorable passphrases (local wordlist).
  const WORDS = ('able acid acre aged army atom aunt back bake ball band bank bare barn base bath bead beam bean bear beat beef beer bell belt bend best bike bill bird bite blue boat body bold bolt bone book boot born boss both bowl brag bran brew brick brief broom brush buddy bulk bull bump bunk bush busy cage cake calm camp cane cape card care cart case cash cast cave cell chat chef chew chin chip chop city clap claw clay clip club clue coal coat code coin cold comb cook cool cope copy cord core cork corn cost cove crab crew crib crop crow cube cult curl dart dash data dawn deal dear debt deck deep deer desk dial dice dime dine dirt dish dock does dole dome door dose dove down drag draw drip drop drum duck dusk dust duty each earl earn ease east easy echo edge eggs envy epic even ever evil exam exit face fact fade fair fall fame fang farm fast fawn fear feed feel fern file fill film find fine fire fish five flag flat flee flew flip flow foam foil fold folk font food fool foot fork form fort foul four free frog fuel full fund fury fuse gain gala game gang gate gave gear gift gill glad glow glue goal goat gold golf gone good gown grab gray grew grid grim grip grow gulf hail hair half hall halt hand hang hard harm hawk haze head heal heap hear heat herb herd hero hide high hike hill hint hire hiss hive hold hole home hood hook hope horn hose host hour huge hull hump hunt hurt icon idea idle inch iris iron item jade jail jars jazz jets join joke jump junk jury just keen keep kept kick kind king kiss kite knee knew knit knob knot know lace lack lady lake lamb lamp land lane lard lark last late lava lawn lazy leaf leak lean leap left lend lens lent less life lift like lima lime limp line link lint lion list live load loaf loan lock loft logo lone long look loop lord lose loss lost loud love luck lump lung lush lute mail main make mane many maps mare mark mask mast mate math maze meal mean meat meek melt menu mere mesh mild mile milk mill mind mine mint mist moat mode mold mole monk mood moon more moss most moth move much mule mush must mute myth nail name navy neat neck need nest news next nice nine node none noon nose note noun oak oath obey oboe odds okay once only onto open oval oven owls pace pack pact page paid pail pair palm pane park part pass past path pawn peak pear peek peel peer pest pike pile pine pint pipe plan play plea plot plow plug plum plus poem poet poke pole poll pond pony pool poor pope pork port pose post pour pray prep prey prop pull pump pure push quit race rack raft rage rail rain rake ramp rank rare rash rate rave read real reap rear reed reef reek reel rein rely rent rest rice rich ride rift ring riot ripe rise risk road roam roar robe rock rode role roll roof room root rope rose rosy ruby rude rug ruin rule rung runs rush rust sack safe sage said sail salt same sand sane sang sash save scan scar seal seam seat seed seek seem seen self sell send sent sept shed shin ship shoe shop shot show shut side sigh sign silk sill silo sing sink site size skin skip slab slam slap sled slid slim slip slot slow slug snap snow soak soap soar sock soda sofa soft soil sold sole solo some song soon sort soul soup sour span spar spin spot spun spur stem step stir stop stow stub stud stun such suit sung sunk sure surf swam swan swap swat sway swim tack tail tale talk tall tame tank tape task taxi teak teal team tear tell tend tent term test text than that thaw them then thin this thud thus tick tide tidy tied tier tile till tilt time tiny tips toad toast toe toil told toll tomb tone tons took tool torn toss tour town toys trap tray tree trek trim trip trot true tube tuck tune turf turn tusk twig twin type ugly undo unit unto upon urge used user vain vale vane vase vast veal veil vein verb very vest veto vial vibe vice view vine visa void volt vote wade wage wail wait wake walk wall wand want ward ware warm warn warp wart wash wasp wave waxy weak wear weed week weep well went were west what when whip whom wick wide wife wild will wind wine wing wink wire wise wish wolf wood wool word wore work worm worn wrap wren yard yarn yawn year yell yoga yolk your zero zinc zone zoom').split(' ');

  function passphrase(count, { number = true, cap = true, sep = '-' } = {}) {
    const words = [];
    for (let i = 0; i < count; i++) {
      let w = pick(WORDS);
      if (cap) w = w[0].toUpperCase() + w.slice(1);
      words.push(w);
    }
    if (number) words.splice(randInt(words.length + 1), 0, String(randInt(100)).padStart(2, '0'));
    const phrase = words.join(sep);
    // entropy from the generator's own choices (word list size + the digit draw), not the final string length.
    let bits = count * Math.log2(WORDS.length);
    if (number) bits += Math.log2(100) + Math.log2(count + 1);
    return { phrase, bits: +bits.toFixed(1) };
  }

  const toBytes = (str) => (typeof TextEncoder !== 'undefined' ? new TextEncoder().encode(str) : Uint8Array.from(Buffer.from(str, 'utf8')));
  const fromBytes = (u8) => (typeof TextDecoder !== 'undefined' ? new TextDecoder().decode(u8) : Buffer.from(u8).toString('utf8'));
  const hex = (u8) => [...u8].map((b) => b.toString(16).padStart(2, '0')).join('');

  // ---- Hidden-character & homoglyph scanner ----
  // Latin look-alikes from other scripts, commonly abused in phishing (e.g. раypal.com with Cyrillic а/р).
  const HOMOGLYPHS = {
    'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y', 'і': 'i', 'ј': 'j', 'һ': 'h', 'ԁ': 'd', 'ԛ': 'q', 'ѕ': 's', 'ց': 'g',
    'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Υ': 'Y', 'Χ': 'X', 'ο': 'o', 'α': 'a', 'А': 'A', 'В': 'B', 'С': 'C', 'Е': 'E', 'Н': 'H', 'К': 'K', 'М': 'M', 'О': 'O', 'Р': 'P', 'Т': 'T', 'Х': 'X',
    '․': '.', '。': '.', '．': '.', '⁄': '/', '∕': '/',
  };
  const INVISIBLE = {
    '​': 'zero-width space', '‌': 'zero-width non-joiner', '‍': 'zero-width joiner', '﻿': 'zero-width no-break space (BOM)', '⁠': 'word joiner', '­': 'soft hyphen', '᠎': 'Mongolian vowel separator',
  };
  const BIDI = {
    '‪': 'left-to-right embedding', '‫': 'right-to-left embedding', '‬': 'pop directional formatting', '‭': 'left-to-right override', '‮': 'right-to-left override', '⁦': 'left-to-right isolate', '⁧': 'right-to-left isolate', '⁨': 'first-strong isolate', '⁩': 'pop directional isolate',
  };
  const ODD_SPACE = { ' ': 'non-breaking space', ' ': 'figure space', ' ': 'narrow no-break space', ' ': 'thin space', '　': 'ideographic space', ' ': 'hair space' };

  function scanSuspicious(text) {
    const hits = [];
    const cp = (c) => 'U+' + c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0');
    let scripts = new Set();
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (INVISIBLE[c]) hits.push({ i, char: c, code: cp(c), kind: 'invisible', why: INVISIBLE[c] + ' — invisible character hidden in the text' });
      else if (BIDI[c]) hits.push({ i, char: c, code: cp(c), kind: 'bidi', why: BIDI[c] + ' — can reorder text to disguise it (a known spoofing trick)' });
      else if (ODD_SPACE[c]) hits.push({ i, char: c, code: cp(c), kind: 'space', why: ODD_SPACE[c] + ' — looks like a normal space but is not' });
      else if (HOMOGLYPHS[c]) hits.push({ i, char: c, code: cp(c), kind: 'homoglyph', why: `look-alike of "${HOMOGLYPHS[c]}" from another alphabet — classic in fake web addresses` });
      else if (c.charCodeAt(0) < 32 && c !== '\n' && c !== '\t' && c !== '\r') hits.push({ i, char: c, code: cp(c), kind: 'control', why: 'control character' });
      // track script mixing for letters
      const code = c.codePointAt(0);
      if (code >= 0x0400 && code <= 0x04FF) scripts.add('Cyrillic');
      else if (code >= 0x0370 && code <= 0x03FF) scripts.add('Greek');
      else if ((code >= 0x41 && code <= 0x5A) || (code >= 0x61 && code <= 0x7A)) scripts.add('Latin');
    }
    const mixed = scripts.size > 1;
    return { hits, scripts: [...scripts], mixed };
  }

  // ---- Email header parser ----
  function parseHeaders(raw) {
    // unfold continuation lines (leading whitespace continues the previous header)
    const lines = String(raw).replace(/\r\n/g, '\n').split('\n');
    const headers = [];
    for (const line of lines) {
      if (/^[ \t]/.test(line) && headers.length) headers[headers.length - 1].value += ' ' + line.trim();
      else { const idx = line.indexOf(':'); if (idx > 0) headers.push({ name: line.slice(0, idx).trim(), value: line.slice(idx + 1).trim() }); else if (line.trim() === '') break; }
    }
    const get = (n) => { const h = headers.find((x) => x.name.toLowerCase() === n.toLowerCase()); return h ? h.value : ''; };
    const getAll = (n) => headers.filter((x) => x.name.toLowerCase() === n.toLowerCase()).map((x) => x.value);

    const received = getAll('Received').reverse(); // oldest first
    const hops = received.map((r) => {
      const from = (/from\s+([^\s;]+)/i.exec(r) || [])[1] || '';
      const by = (/by\s+([^\s;]+)/i.exec(r) || [])[1] || '';
      const when = (r.split(';').pop() || '').trim();
      return { from, by, when };
    });
    const authRaw = (get('Authentication-Results') + ' ' + get('ARC-Authentication-Results') + ' ' + get('Received-SPF')).toLowerCase();
    const verdict = (kind) => { const m = new RegExp(kind + '=(pass|fail|softfail|neutral|none|temperror|permperror)').exec(authRaw); return m ? m[1] : 'not found'; };
    const auth = { spf: verdict('spf'), dkim: verdict('dkim'), dmarc: verdict('dmarc') };
    const from = get('From');
    const fromDomain = (/@([^\s>]+)/.exec(from) || [])[1] || '';
    const returnPath = get('Return-Path');
    const rpDomain = (/@([^\s>]+)/.exec(returnPath) || [])[1] || '';
    const mismatch = fromDomain && rpDomain && !rpDomain.endsWith(fromDomain) && !fromDomain.endsWith(rpDomain);
    return {
      summary: { from: get('From'), to: get('To'), subject: get('Subject'), date: get('Date'), messageId: get('Message-ID'), returnPath, replyTo: get('Reply-To') },
      auth, hops, hopCount: hops.length, fromDomain, rpDomain, mismatch,
      flags: [
        auth.spf === 'fail' && 'SPF failed — the sending server is not authorised for this From domain.',
        auth.dkim === 'fail' && 'DKIM signature failed — the message may have been altered or forged.',
        auth.dmarc === 'fail' && 'DMARC failed — this is a strong sign of spoofing.',
        mismatch && `Return-Path (${rpDomain}) does not match the From domain (${fromDomain}) — common in spoofed mail.`,
      ].filter(Boolean),
    };
  }

  // ---- Steganography LSB codec over an RGBA byte array ----
  // Message layout (bits, written into the low bit of R,G,B of each pixel; alpha untouched):
  //   magic "CRB1" (32 bits) | length (32 bits, big-endian) | message bytes
  const STEG_MAGIC = [0x43, 0x52, 0x42, 0x31];
  function stegCapacityBytes(rgbaLen) { const px = rgbaLen / 4; return Math.floor((px * 3) / 8) - 8; }
  function stegEmbed(rgba, msgBytes) {
    const header = Uint8Array.from([...STEG_MAGIC, (msgBytes.length >>> 24) & 255, (msgBytes.length >>> 16) & 255, (msgBytes.length >>> 8) & 255, msgBytes.length & 255]);
    const payload = concat(header, msgBytes);
    const totalBits = payload.length * 8;
    const px = rgba.length / 4;
    if (totalBits > px * 3) throw new Error('Message is too long for this image. Use a bigger image or a shorter message.');
    let bit = 0;
    for (let p = 0; p < px && bit < totalBits; p++) {
      for (let ch = 0; ch < 3 && bit < totalBits; ch++) {
        const idx = p * 4 + ch;
        const b = (payload[bit >> 3] >> (7 - (bit & 7))) & 1;
        rgba[idx] = (rgba[idx] & 0xFE) | b;
        bit++;
      }
    }
    return rgba;
  }
  function stegExtract(rgba) {
    const px = rgba.length / 4;
    const readBits = (count, startBit) => { const out = new Uint8Array(Math.ceil(count / 8)); for (let k = 0; k < count; k++) { const bitpos = startBit + k; const p = Math.floor(bitpos / 3); const ch = bitpos % 3; const v = rgba[p * 4 + ch] & 1; out[k >> 3] |= v << (7 - (k & 7)); } return out; };
    const head = readBits(64, 0);
    for (let i = 0; i < 4; i++) if (head[i] !== STEG_MAGIC[i]) return null;
    const len = (head[4] << 24) | (head[5] << 16) | (head[6] << 8) | head[7];
    if (len < 0 || len > stegCapacityBytes(rgba.length) + 8) return null;
    const body = readBits(len * 8, 64);
    return fromBytes(body.subarray(0, len));
  }

  const api = { sha1, hmacSha1, base32Decode, totp, randBytes, randInt, pick, shuffle, entropyBits, crackTime, WORDS, passphrase, toBytes, fromBytes, hex, scanSuspicious, parseHeaders, stegEmbed, stegExtract, stegCapacityBytes, concat };
  if (typeof window !== 'undefined') window.Kit = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  return api;
})();
