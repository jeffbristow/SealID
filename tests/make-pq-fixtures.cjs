/* Seal ID 1.6.0 — makes tests/fixtures/pq/*.asc: keys with RFC 9980 post-quantum
 * subkeys, made by Seal Chat's own code (C:\SealChat-Development\sealchat, 1.13+).
 *   node tests/make-pq-fixtures.cjs [path-to-sealchat]
 * Test keys only (passphrase "test-pass-123"). The output is committed; this
 * only needs to run again to change the fixtures. */
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const SC = path.resolve(process.argv[2] || path.join(__dirname, '../../SealChat-Development/sealchat'));
const { Identity } = require(path.join(SC, 'src/main/identity'));
const pqc = require(path.join(SC, 'src/main/pqc'));
const openpgp = require(path.join(SC, 'node_modules/openpgp'));
const { readPackets, writePacket, binaryOf } = pqc._internal;

const OUT = path.join(__dirname, 'fixtures/pq');
const PASS = 'test-pass-123';
fs.mkdirSync(OUT, { recursive: true });
const put = (name, text) => fs.writeFileSync(path.join(OUT, name), text.replace(/\r\n/g, '\n'));
const armorPub = bin => openpgp.armor(openpgp.enums.armor.publicKey, bin);

/** The public key packets of an armored key, as Seal Chat publishes it. */
async function pubBin(id) { return Buffer.from(await binaryOf(id.pubArmored)); }

/** A post-quantum subkey bound with custom options (expiry, flags) — like pqc.addSubkey. */
async function oddSubkey(id, { expiresIn = 0, flags, back = 0 }) {
  const priv = id.priv;
  const when = new Date(Math.floor((Date.now() - back * 1000) / 1000) * 1000);
  const ts = Buffer.alloc(4); ts.writeUInt32BE(when.getTime() / 1000);
  const pubBody = Buffer.concat([Buffer.from([4]), ts, Buffer.from([35]), crypto.randomBytes(32), crypto.randomBytes(1184)]);
  const sig = new openpgp.SignaturePacket();
  sig.signatureType = openpgp.enums.signature.subkeyBinding;
  sig.publicKeyAlgorithm = priv.keyPacket.algorithm;
  sig.hashAlgorithm = openpgp.enums.hash.sha512;
  sig.keyFlags = [flags ?? (openpgp.enums.keyFlags.encryptCommunication | openpgp.enums.keyFlags.encryptStorage)];
  if (expiresIn) { sig.keyExpirationTime = expiresIn; sig.keyNeverExpires = false; }
  const bind = { writeForHash: () => Buffer.concat([Buffer.from([0x99, pubBody.length >> 8, pubBody.length & 0xff]), pubBody]) };   // as pqc.js
  await sig.sign(priv.keyPacket, { key: priv.keyPacket, bind }, when, false, openpgp.config);
  return Buffer.concat([writePacket(14, pubBody), writePacket(2, Buffer.from(sig.write()))]);
}

(async () => {
  // 1. a Seal Chat key with its post-quantum subkey (private + public) and the classic-only copy
  const a = await new Identity().load(await Identity.generate({ name: 'PQ Test', passphrase: PASS }), PASS);
  const priv = await a.addPQ();
  put('sealchat-priv.asc', priv);
  put('sealchat-pub.asc', a.pubArmored);
  const classic = await openpgp.readKey({ armoredKey: a.pubArmored });   // OpenPGP.js drops the subkey
  put('classic-pub.asc', classic.armor());

  // 2. renewed: the first subkey retired (revoked), a new one active
  const r = await a.renewPQ();
  put('renewed-pub.asc', a.pubArmored);
  put('renewed-priv.asc', r.armored);

  // 3. another key's subkey grafted on (bound by the OTHER key) — must not count
  const b = await new Identity().load(await Identity.generate({ name: 'Other', passphrase: PASS }), PASS);
  await b.addPQ();
  const bPackets = readPackets(await pubBin(b));
  const iPq = bPackets.findIndex(p => p.tag === 14 && p.body[5] === 35);
  const stolen = Buffer.concat(bPackets.slice(iPq, iPq + 2).map(p => writePacket(p.tag, p.body)));
  put('grafted-pub.asc', armorPub(Buffer.concat([Buffer.from(await binaryOf(classic.armor())), stolen])));

  // 4. expired (bound for one hour, two days ago) and 5. bound for signing only
  const c = await new Identity().load(await Identity.generate({ name: 'Odd', passphrase: PASS }), PASS);
  const cClassic = Buffer.from(await binaryOf(c.pubArmored));
  put('expired-pub.asc', armorPub(Buffer.concat([cClassic, await oddSubkey(c, { expiresIn: 3600, back: 2 * 86400 })])));
  put('signonly-pub.asc', armorPub(Buffer.concat([cClassic, await oddSubkey(c, { flags: openpgp.enums.keyFlags.signData })])));
  put('valid-expiring-pub.asc', armorPub(Buffer.concat([cClassic, await oddSubkey(c, { expiresIn: 10 * 365 * 86400 })])));

  fs.writeFileSync(path.join(OUT, 'info.json'), JSON.stringify({
    passphrase: PASS, fp: a.fp, first: a.pq.find(s => s.retired) ? a.pq.find(s => s.retired).fp : null,
    active: a.pqActive.map(s => s.fp), other: c.fp,
  }, null, 2) + '\n');
  console.log('fixtures written to', OUT);
})().catch(e => { console.error(e); process.exit(1); });
