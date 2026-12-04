// Seal ID 1.6.0 end-to-end: post-quantum mark + the one-click key update
// (api.php?a=key_update, as Seal Chat sends it) against a FRESH local install
// (`php -S` with 'dev' => true and an empty data_dir).
//   node tests/e2e-pq.mjs http://127.0.0.1:18765 <setup_code>
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { dirname, resolve } from 'node:path';

const here = dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
const openpgp = await import(pathToFileURL(resolve(here, '../src/assets/openpgp.min.mjs')).href);
const [base, code] = process.argv.slice(2);
const ID_URL = 'https://id.example.test';
const fx = n => readFileSync(resolve(here, 'fixtures/pq', n), 'utf8');
const info = JSON.parse(fx('info.json'));

let cookie = '', csrf = '', fails = 0;
const ok = (name, cond, extra = '') => { if (!cond) { fails++; console.log('FAIL', name, extra); } else console.log('  ok', name); };
async function req(path, opts = {}) {
  const r = await fetch(base + '/' + path, { ...opts, headers: { ...(opts.headers || {}), Cookie: cookie }, redirect: 'manual' });
  const sc = r.headers.get('set-cookie');
  if (sc) cookie = sc.split(';')[0];
  return r;
}
async function page(path) {
  const r = await req(path);
  const html = await r.text();
  const m = html.match(/<script type="application\/json" id="sealid-data"[^>]*>(.*?)<\/script>/s);
  if (m) { const d = JSON.parse(m[1]); if (d.csrf) csrf = d.csrf; }
  return { status: r.status, html };
}
async function post(path, body, headers = {}) {
  const r = await req(path, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF': csrf, ...headers }, body: JSON.stringify(body) });
  const t = await r.text();
  try { return { status: r.status, ...JSON.parse(t) }; } catch { return { status: r.status, ok: false, error: 'not JSON: ' + t.slice(0, 300) }; }
}
const keyOf = async (armored, pass) => openpgp.decryptKey({ privateKey: await openpgp.readPrivateKey({ armoredKey: armored }), passphrase: pass });
const signWith = k => async text => openpgp.sign({ message: await openpgp.createMessage({ binary: new TextEncoder().encode(text) }), signingKeys: k, detached: true });
const sign = signWith(await keyOf(fx('sealchat-priv.asc'), info.passphrase));

// Set up with the CLASSIC copy of a Seal Chat key (as an older app would have exported it)
await page('setup.php');
ok('setup code', (await post('setup.php?a=code', { code })).ok);
let r = await post('setup.php?a=prepare', { url: ID_URL, name: 'PQ Tester', bio: '', key: fx('classic-pub.asc') });
ok('setup prepare (no post-quantum subkey yet)', r.ok && Array.isArray(r.pq) && r.pq.length === 0, r.error);
r = await post('setup.php?a=finish', { sig: await sign(r.payload), password: '' });
ok('setup finish', r.ok, r.error);
let p = await page('index.php');
ok('profile: no post-quantum mark yet', p.status === 200 && !p.html.includes('s-pq'));

/** What Seal Chat sends (sealid.js keyUpdate). Each call a newer time stamp (the server refuses reuse). */
let clock = Math.floor(Date.now() / 1000) - 600;
async function keyUpdate(key, { ts = ++clock, signer = sign, url = ID_URL, fp = info.fp } = {}) {
  const text = `sealid-key-update-v1|${url}|${fp}|${ts}|${createHash('sha256').update(key, 'utf8').digest('hex')}`;
  return post('api.php?a=key_update', { key, ts, sig: await signer(text) });
}

// One click from Seal Chat
r = await keyUpdate(fx('sealchat-pub.asc'));
ok('key_update accepted', r.ok && r.changed === true && r.pq.length === 1 && r.fp === info.fp, JSON.stringify(r));
p = await page('index.php');
ok('profile shows the post-quantum mark', p.html.includes('class="badge s-pq"') && p.html.includes('Post-quantum encryption'));
const b = await (await req('api.php?a=bundle')).json();
ok('bundle carries the key with the subkey', b.keys[info.fp].includes('PUBLIC KEY BLOCK') && b.keys[info.fp].length > fx('classic-pub.asc').length + 1500);
const stat = await (await req('.well-known/seal-id.json')).json();
ok('static bundle updated too', stat.keys[info.fp] === b.keys[info.fp]);
ok('downloaded key has it', (await (await req('api.php?a=key')).text()) === b.keys[info.fp]);
r = await (await req('api.php?a=claim&domain=nothing.example')).json();
ok('claim API says pq', r.pq === true);

// Refusals
r = await keyUpdate(fx('sealchat-pub.asc'));
ok('same copy again: accepted, nothing changed', r.ok && r.changed === false, JSON.stringify(r));
r = await keyUpdate(fx('sealchat-pub.asc'), { ts: clock - 2 });
ok('a time stamp older than the last one is refused (409)', r.status === 409, JSON.stringify(r));
r = await keyUpdate(fx('sealchat-pub.asc'), { ts: Math.floor(Date.now() / 1000) - 3600 });
ok('stale time stamp refused (422)', r.status === 422);
const otherKey = (await openpgp.generateKey({ userIDs: [{ name: 'Mallory' }], format: 'object' })).privateKey;
r = await keyUpdate(fx('sealchat-pub.asc'), { signer: signWith(otherKey) });
ok('signed by another key refused (403)', r.status === 403, JSON.stringify(r));
r = await keyUpdate(fx('sealchat-pub.asc'), { url: 'https://id.evil.test' });
ok('signature for another Seal ID refused (403)', r.status === 403);
r = await keyUpdate(fx('expired-pub.asc'));
ok('a different key refused (422)', r.status === 422 && /different fingerprint/.test(r.error), JSON.stringify(r));
const t2 = ++clock;
const body = { key: fx('renewed-pub.asc'), ts: t2, sig: await sign('sealid-key-update-v1|' + ID_URL + '|' + info.fp + '|' + t2 + '|' + 'f'.repeat(64)) };
r = await post('api.php?a=key_update', body);
ok('signature over a different key text refused (403)', r.status === 403);
r = await keyUpdate(fx('classic-pub.asc'));
ok('an older copy never removes the subkey', r.ok && r.changed === false && r.pq.length === 1, JSON.stringify(r));

// Seal Chat made a new subkey (renew): merged — new one active, old one retired
r = await keyUpdate(fx('renewed-pub.asc'));
ok('renewal merged: new subkey active, old retired', r.ok && r.changed && JSON.stringify(r.pq) === JSON.stringify(info.active) && JSON.stringify(r.pq_retired) === JSON.stringify([info.first]), JSON.stringify(r));

// Admin: sign in, see it, and pasting the classic copy asks before dropping the subkey
cookie = '';
await page('admin.php');
r = await post('admin.php?a=challenge', {});
r = await post('admin.php?a=login', { sig: await sign(r.payload) });
if (r.csrf) csrf = r.csrf;
ok('admin login', r.ok, r.error);
r = await post('admin.php?a=state', {});
ok('admin state: pq + retired', r.ok && r.identity.pq.length === 1 && r.identity.pq_retired.length === 1);
r = await post('admin.php?a=update_key', { key: fx('classic-pub.asc') });
ok('replacing with a copy WITHOUT the subkey asks first (409 drops_pq)', r.status === 409 && r.code === 'drops_pq' && r.drops[0] === info.active[0], JSON.stringify(r));
r = await post('admin.php?a=update_key', { key: fx('renewed-pub.asc') });
ok('replacing with a full copy: no question', r.ok && r.identity.pq.length === 1);
r = await post('admin.php?a=update_key', { key: fx('classic-pub.asc'), allow_drop: true });
ok('…and when confirmed, it is replaced (mark gone)', r.ok && r.identity.pq.length === 0);
p = await page('index.php');
ok('profile: mark gone', !p.html.includes('class="badge s-pq"'));
r = await post('admin.php?a=update_key', { key: fx('renewed-pub.asc') });
ok('pasting the full copy brings it back', r.ok && r.identity.pq.length === 1);
r = await keyUpdate(fx('renewed-pub.asc'));
ok('rate limit: the 11th one-click update in an hour is refused (429)', r.status === 429, JSON.stringify(r));

// The public checker (looks itself up through peer_verify → needs https; skipped locally) — check_result carries pq
console.log(fails ? `\n${fails} FAILED` : '\nall passed');
process.exit(fails ? 1 : 0);
