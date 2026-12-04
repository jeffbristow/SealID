// Seal ID 1.6.0 — post-quantum subkeys in key files.
//
// Seal Chat 1.12+ adds a post-quantum encryption subkey (RFC 9980,
// ML-KEM-768 + X25519, algorithm 35) to its key. OpenPGP.js 6.3 can't read
// that kind of subkey and silently leaves it out whenever it writes a key —
// so a backup made here, or a public key sent at setup, would lose it.
//
// Seal ID never USES the subkey (it only signs, with the main key). This file
// just carries it along: it finds the subkey's packets in the file the owner
// loaded and puts them back into every key Seal ID writes. For a private key
// that means opening and re-locking the subkey's secret part with a passphrase,
// the standard v4 way (S2K usage 254, AES, iterated+salted SHA-256, SHA-1
// check) — the same format Seal Chat writes.

const PQ_PUB = { 35: 1 + 4 + 1 + 32 + 1184 };       // v4 public part of an algorithm-35 key: 1222 bytes
const enc = new TextEncoder();

/* ---------------- packets ---------------- */

/** Binary OpenPGP data → [{ tag, body }] (old and new packet formats). */
export function readPackets(bin) {
  const out = [];
  let p = 0;
  while (p < bin.length) {
    const h = bin[p++];
    if (!(h & 0x80)) throw new Error('Not an OpenPGP key');
    let tag, len;
    if (h & 0x40) {
      tag = h & 0x3f;
      const o = bin[p++];
      if (o < 192) len = o;
      else if (o < 224) len = ((o - 192) << 8) + bin[p++] + 192;
      else if (o === 255) { len = ((bin[p] << 24) | (bin[p + 1] << 16) | (bin[p + 2] << 8) | bin[p + 3]) >>> 0; p += 4; }
      else throw new Error('Partial lengths are not allowed in a key');
    } else {
      tag = (h >> 2) & 0x0f;
      const lt = h & 3;
      if (lt === 0) len = bin[p++];
      else if (lt === 1) { len = (bin[p] << 8) | bin[p + 1]; p += 2; }
      else if (lt === 2) { len = ((bin[p] << 24) | (bin[p + 1] << 16) | (bin[p + 2] << 8) | bin[p + 3]) >>> 0; p += 4; }
      else len = bin.length - p;
    }
    if (p + len > bin.length) throw new Error('The key file is cut short');
    out.push({ tag, body: bin.subarray(p, p + len) });
    p += len;
  }
  return out;
}

export function writePacket(tag, body) {
  const n = body.length;
  const head = n < 192 ? [n] : n < 8384 ? [((n - 192) >> 8) + 192, (n - 192) & 0xff] : [255, (n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
  return concat(Uint8Array.of(0xc0 | tag, ...head), body);
}

export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, a) => n + a.length, 0));
  let o = 0;
  for (const a of parts) { out.set(a, o); o += a.length; }
  return out;
}

/* ---------------- armor ---------------- */

export function dearmor(text) {
  const m = /-----BEGIN PGP ([A-Z ]+)-----\r?\n([\s\S]*?)-----END PGP \1-----/.exec(text);
  if (!m) throw new Error('Not an armored OpenPGP block');
  const lines = m[2].split(/\r?\n/);
  let i = 0;
  while (i < lines.length && lines[i].trim() !== '') i++;          // headers end at the first empty line
  const b64 = lines.slice(i + 1).filter(l => l && !l.startsWith('=')).join('');
  const bin = Uint8Array.from(atob(b64.replace(/\s+/g, '')), c => c.charCodeAt(0));
  return { kind: m[1], bin };
}

function crc24(data) {
  let crc = 0xb704ce;
  for (const b of data) {
    crc ^= b << 16;
    for (let i = 0; i < 8; i++) { crc <<= 1; if (crc & 0x1000000) crc ^= 0x1864cfb; }
  }
  crc &= 0xffffff;
  return Uint8Array.of((crc >> 16) & 0xff, (crc >> 8) & 0xff, crc & 0xff);
}

const b64 = bytes => { let s = ''; for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000)); return btoa(s); };

export function armor(kind, bin) {
  return `-----BEGIN PGP ${kind}-----\n\n` + b64(bin).replace(/(.{64})/g, '$1\n').replace(/\n$/, '') + '\n=' + b64(crc24(bin)) + `\n-----END PGP ${kind}-----\n`;
}

/* ---------------- finding the subkeys ---------------- */

/**
 * The post-quantum subkeys of a key (binary), each with the signatures that
 * follow it (binding, revocation). Secret ones keep their (locked) secret part.
 * → [{ pub, secret|null, sigs: [body] }]
 */
export function pqGroups(bin) {
  const groups = [];
  let cur = null;
  for (const { tag, body } of readPackets(bin)) {
    if (tag === 7 || tag === 14) {
      const len = body[0] === 4 ? PQ_PUB[body[5]] : undefined;
      cur = len && body.length >= len ? { pub: body.slice(0, len), secret: tag === 7 ? body.slice(len) : null, sigs: [] } : null;
      if (cur && (tag === 14 || cur.secret.length)) groups.push(cur);
      else cur = null;
    } else if (tag === 2) {
      if (cur) cur.sigs.push(body.slice());
    } else {
      cur = null;
    }
  }
  return groups;
}

/** The packets for one group: a public subkey, or a secret subkey with the given secret part. */
export function groupPackets(g, secretPart) {
  return concat(secretPart ? writePacket(7, concat(g.pub, secretPart)) : writePacket(14, g.pub), ...g.sigs.map(s => writePacket(2, s)));
}

/* ---------------- passphrase locking (S2K) ---------------- */

const HASH = { 2: 'SHA-1', 8: 'SHA-256', 9: 'SHA-384', 10: 'SHA-512' };
const AES_LEN = { 7: 16, 8: 24, 9: 32 };
const S2K_COUNT = 224;                                // OpenPGP.js's default work factor (16 MB hashed)

async function s2k(passphrase, type, hashId, salt, countByte, keyLen) {
  const name = HASH[hashId];
  if (!name) throw new Error('Unsupported passphrase hash');
  const data = concat(type === 0 ? new Uint8Array(0) : salt, enc.encode(passphrase));
  let count = type === 3 ? (16 + (countByte & 15)) << ((countByte >> 4) + 6) : data.length;
  if (count < data.length) count = data.length;
  const parts = [];
  let have = 0;
  for (let i = 0; have < keyLen; i++) {
    const buf = new Uint8Array(i + count);            // i zero bytes, then data repeated to `count` bytes
    if (data.length) for (let off = i; off < buf.length; off += data.length) buf.set(data.subarray(0, Math.min(data.length, buf.length - off)), off);
    const d = new Uint8Array(await crypto.subtle.digest(name, buf));
    parts.push(d);
    have += d.length;
  }
  return concat(...parts).slice(0, keyLen);
}

/** CFB-128 as OpenPGP uses it for locked keys, built on AES-CBC with a zero IV (one block = plain AES). */
async function cfb(keyBytes, iv, data, decrypt) {
  const k = await crypto.subtle.importKey('raw', keyBytes, 'AES-CBC', false, ['encrypt']);
  const zero = new Uint8Array(16);
  const out = new Uint8Array(data.length);
  let prev = iv.slice();
  for (let off = 0; off < data.length; off += 16) {
    const ks = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv: zero }, k, prev));
    const chunk = data.subarray(off, off + 16);
    for (let i = 0; i < chunk.length; i++) out[off + i] = chunk[i] ^ ks[i];
    prev = (decrypt ? chunk : out.subarray(off, off + 16)).slice();
  }
  return out;
}

const sum16 = m => { let s = 0; for (const b of m) s = (s + b) & 0xffff; return s; };
const equal = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

/** Secret part → the subkey's secret material. Throws 'WRONG_PASSPHRASE' / 'UNSUPPORTED'. */
export async function unlockSecret(secret, passphrase) {
  const usage = secret[0];
  if (usage === 0) {
    const m = secret.subarray(1, secret.length - 2);
    if (((secret[secret.length - 2] << 8) | secret[secret.length - 1]) !== sum16(m)) throw new Error('DAMAGED');
    return m.slice();
  }
  if (usage !== 254 && usage !== 255) throw new Error('UNSUPPORTED');
  const keyLen = AES_LEN[secret[1]];
  const type = secret[2], hashId = secret[3];
  if (!keyLen || ![0, 1, 3].includes(type)) throw new Error('UNSUPPORTED');
  let p = 4, salt = new Uint8Array(0), count = 0;
  if (type !== 0) { salt = secret.subarray(p, p + 8); p += 8; }
  if (type === 3) count = secret[p++];
  const iv = secret.subarray(p, p + 16);
  p += 16;
  const plain = await cfb(await s2k(passphrase || '', type, hashId, salt, count, keyLen), iv, secret.subarray(p), true);
  if (usage === 254) {
    const m = plain.subarray(0, plain.length - 20);
    if (!equal(new Uint8Array(await crypto.subtle.digest('SHA-1', m)), plain.subarray(plain.length - 20))) throw new Error('WRONG_PASSPHRASE');
    return m.slice();
  }
  const m = plain.subarray(0, plain.length - 2);
  if (((plain[plain.length - 2] << 8) | plain[plain.length - 1]) !== sum16(m)) throw new Error('WRONG_PASSPHRASE');
  return m.slice();
}

/** Material → secret part: unlocked (no passphrase) or locked with AES-256 / iterated SHA-256. */
export async function lockSecret(material, passphrase) {
  if (!passphrase) { const s = sum16(material); return concat(Uint8Array.of(0), material, Uint8Array.of(s >> 8, s & 0xff)); }
  const salt = crypto.getRandomValues(new Uint8Array(8));
  const iv = crypto.getRandomValues(new Uint8Array(16));
  const key = await s2k(passphrase, 3, 8, salt, S2K_COUNT, 32);
  const sha = new Uint8Array(await crypto.subtle.digest('SHA-1', material));
  return concat(Uint8Array.of(254, 9, 3, 8), salt, Uint8Array.of(S2K_COUNT), iv, await cfb(key, iv, concat(material, sha), false));
}
