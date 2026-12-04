// Seal ID 1.6.0 — the browser keeps post-quantum subkeys (assets/pqkeys.js + sign.js).
//   node tests/test-pqkeys.mjs            (Node 20+: same Web Crypto API as the browser)
// Cross-checks: PHP (Pgp::readKey) reads what the browser writes, and — when
// C:\SealChat-Development\sealchat (or SEALCHAT_DIR) is there — Seal Chat opens it too.
import { readFileSync, writeFileSync, mkdtempSync, existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';

const here = dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
const { signer } = await import(pathToFileURL(resolve(here, '../src/assets/sign.js')).href);
const pk = await import(pathToFileURL(resolve(here, '../src/assets/pqkeys.js')).href);
const fx = n => readFileSync(resolve(here, 'fixtures/pq', n), 'utf8');
const info = JSON.parse(fx('info.json'));

let fails = 0, passes = 0;
const ok = (name, cond, extra = '') => { if (cond) passes++; else { fails++; console.log('FAIL', name, extra); } };
const tmp = mkdtempSync(join(tmpdir(), 'sealid-pq-'));
const php = (file) => JSON.parse(execFileSync('php', ['-r', `require ${JSON.stringify(resolve(here, '../src/lib/openpgp.php'))}; $k = Pgp::readKey(file_get_contents($argv[1])); echo json_encode(['fp' => $k['fp'], 'pq' => array_column($k['pq'], 'fp'), 'retired' => array_column($k['pq_retired'], 'fp')]);`, file]).toString());
const save = (name, text) => { const f = join(tmp, name); writeFileSync(f, text); return f; };
/** Secret material of each post-quantum subkey in an armored private key (unlocked with pass). */
const materials = async (armored, pass) => Promise.all(pk.pqGroups(pk.dearmor(armored).bin).map(g => pk.unlockSecret(g.secret, pass)));
const hex = a => Buffer.from(a).toString('hex');

// 1. load a Seal Chat key: the subkey is found and opened with the same passphrase
const fp = await signer.load(fx('sealchat-priv.asc'), info.passphrase);
ok('loads the Seal Chat key', fp === info.fp && signer.pqCount() === 1);
const orig = (await materials(fx('sealchat-priv.asc'), info.passphrase)).map(hex);
ok('original subkey opens', orig.length === 1 && orig[0].length === 96 * 2);

// 2. public key (setup) keeps the subkey — PHP sees it bound
const pub = await signer.publicArmored();
let r = php(save('pub.asc', pub));
ok('public key keeps the subkey (PHP sees it)', r.fp === info.fp && r.pq.length === 1, JSON.stringify(r));
ok('same subkey as Seal Chat published', JSON.stringify(r.pq) === JSON.stringify(php(resolve(here, 'fixtures/pq/sealchat-pub.asc')).pq));

// 3. unlocked copy for the saved-key store → loads again without a passphrase, same subkey
const sec = await signer.secretArmored();
ok('unlocked copy keeps the subkey', JSON.stringify((await materials(sec, '')).map(hex)) === JSON.stringify(orig));
signer.forget();
ok('forget clears it', signer.pqCount() === 0 && !signer.loaded());
await signer.load(sec, '');
ok('saved copy loads back with its subkey', signer.fp() === info.fp && signer.pqCount() === 1);

// 4. backup locked with a NEW passphrase: classic part and subkey both use it
const backup = await signer.exportLocked('a-new-passphrase-42');
ok('backup subkey opens with the new passphrase', JSON.stringify((await materials(backup, 'a-new-passphrase-42')).map(hex)) === JSON.stringify(orig));
let wrong = '';
try { await materials(backup, info.passphrase); } catch (e) { wrong = e.message; }
ok('…and not with the old one', wrong === 'WRONG_PASSPHRASE');
signer.forget();
let threw = false;
try { await signer.load(backup, info.passphrase); } catch { threw = true; }
ok('backup refuses the old passphrase', threw);
await signer.load(backup, 'a-new-passphrase-42');
ok('backup loads with the new passphrase', signer.pqCount() === 1);

// 5. a renewed key: retired subkey + revocation and the new one both carried along
signer.forget();
await signer.load(fx('renewed-priv.asc'), info.passphrase);
ok('renewed key: both subkeys found', signer.pqCount() === 2);
r = php(save('renewed.asc', await signer.publicArmored()));
ok('renewed key: active and retired as Seal Chat made them', JSON.stringify(r.pq) === JSON.stringify(info.active) && JSON.stringify(r.retired) === JSON.stringify([info.first]), JSON.stringify(r));

// 6. a subkey locked with ANOTHER passphrase is carried along untouched (never dropped)
signer.forget();
const g = pk.pqGroups(pk.dearmor(fx('sealchat-priv.asc')).bin)[0];
const otherLocked = await pk.lockSecret(await pk.unlockSecret(g.secret, info.passphrase), 'some-other-pass-77');
const classicBin = pk.dearmor(fx('sealchat-priv.asc')).bin.subarray(0, pk.dearmor(fx('sealchat-priv.asc')).bin.length - pk.groupPackets(g, g.secret).length);
const mixed = pk.armor('PRIVATE KEY BLOCK', pk.concat(classicBin, pk.groupPackets(g, otherLocked)));
await signer.load(mixed, info.passphrase);
const kept = await signer.exportLocked('a-new-passphrase-42');
ok('subkey with another passphrase: kept, still locked with it', hex((await materials(kept, 'some-other-pass-77'))[0]) === orig[0]);

// 7. armor round trip
const bin = pk.dearmor(pub).bin;
ok('armor/dearmor round trip', hex(pk.dearmor(pk.armor('PUBLIC KEY BLOCK', bin)).bin) === hex(bin));

// 8. Seal Chat opens Seal ID's backup (same format both ways)
const SC = process.env.SEALCHAT_DIR || resolve(here, '../../SealChat-Development/sealchat');
if (existsSync(join(SC, 'src/main/identity.js'))) {
  const require = createRequire(import.meta.url);
  const { Identity } = require(join(SC, 'src/main/identity.js'));
  const id = await new Identity().load(backup, 'a-new-passphrase-42');
  ok('Seal Chat opens the backup with its post-quantum subkey', id.fp === info.fp && id.pqActive.length === 1 && php(resolve(here, 'fixtures/pq/sealchat-pub.asc')).pq[0] === id.pqActive[0].fp);
} else console.log('  (Seal Chat not found — skipped the Seal Chat cross-check)');

console.log(`\n${passes} passed, ${fails} failed`);
process.exit(fails ? 1 : 0);
