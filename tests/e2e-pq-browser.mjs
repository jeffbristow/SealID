// Browser test (1.6.0): set up a Seal ID with a Seal Chat key that has a post-quantum
// subkey, in headless Microsoft Edge — the subkey must survive setup, the saved key on
// this device, and Back up your key. Run against a FRESH install (php -S, 'dev' => true):
//   node tests/e2e-pq-browser.mjs <url> <setup_code> <empty out dir with a dl/ folder>
import { spawn, execFileSync } from 'node:child_process';
import { writeFileSync, readFileSync, readdirSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
const here = dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
const [base, code, out] = process.argv.slice(2);
const pk = await import(pathToFileURL(resolve(here, '../src/assets/pqkeys.js')).href);
const fx = n => readFileSync(resolve(here, 'fixtures/pq', n), 'utf8');
const info = JSON.parse(fx('info.json'));
let fails = 0;
const ok = (n, c, x = '') => { if (!c) { fails++; console.log('FAIL', n, x); } else console.log('  ok', n); };
const php = text => { const f = join(out, 'k.asc'); writeFileSync(f, text); return JSON.parse(execFileSync('php', ['-r', `require ${JSON.stringify(resolve(here, '../src/lib/openpgp.php'))}; $k = Pgp::readKey(file_get_contents($argv[1])); echo json_encode(array_column($k['pq'], 'fp'));`, f]).toString()); };
const pqMaterial = async (armored, pass) => Buffer.from(await pk.unlockSecret(pk.pqGroups(pk.dearmor(armored).bin)[0].secret, pass)).toString('hex');

const edge = 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe';
const proc = spawn(edge, ['--headless=new', '--disable-gpu', '--remote-debugging-port=19339', '--user-data-dir=' + process.env.TEMP + '/sealid-pq160', 'about:blank'], { stdio: 'ignore' });
setTimeout(() => { console.log('TIMEOUT'); proc.kill(); process.exit(2); }, 150000);
const wait = ms => new Promise(r => setTimeout(r, ms));
let ws;
for (let i = 0; i < 40 && !ws; i++) { try { const t = await (await fetch('http://127.0.0.1:19339/json')).json(); const p = t.find(x => x.type === 'page'); if (p) ws = new WebSocket(p.webSocketDebuggerUrl); } catch {} await wait(250); }
if (ws.readyState !== 1) await new Promise(r => ws.addEventListener('open', r));
let id = 0; const pend = new Map(); const errs = []; const posts = [];
ws.addEventListener('message', e => {
  const m = JSON.parse(e.data);
  if (m.id && pend.has(m.id)) { pend.get(m.id)(m); pend.delete(m.id); }
  if (m.method === 'Runtime.exceptionThrown') errs.push(m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text);
  if (m.method === 'Network.requestWillBeSent') posts.push({ url: m.params.request.url, body: m.params.request.postData || '' });
});
const send = (method, params = {}) => new Promise(r => { const i = ++id; pend.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });
const ev = async e => { const r = await send('Runtime.evaluate', { expression: e, awaitPromise: true, returnByValue: true }); return r.result?.result?.value; };
const shot = async name => { const s = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true }); writeFileSync(out + '/' + name + '.png', Buffer.from(s.result.data, 'base64')); };
const until = async (expr, ms = 20000) => { for (let t = 0; t < ms; t += 200) { if (await ev(expr)) return true; await wait(200); } return false; };
const clickText = (sel, text) => ev(`(() => { const b = [...document.querySelectorAll(${JSON.stringify(sel)})].find(x => x.textContent.trim() === ${JSON.stringify(text)}); if (!b) return false; b.click(); return true; })()`);
const setVal = (sel, v) => ev(`(() => { const e = document.querySelector(${JSON.stringify(sel)}); e.value = ${JSON.stringify(v)}; e.dispatchEvent(new Event('input')); return true; })()`);

await send('Page.enable'); await send('Runtime.enable'); await send('Network.enable');
await send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: out.replace(/\//g, '\\') + '\\dl' });
await send('Emulation.setDeviceMetricsOverride', { width: 900, height: 1100, deviceScaleFactor: 1, mobile: false });

// --- setup with the Seal Chat private key, unlocked in the page
await send('Page.navigate', { url: base + '/setup.php' });
await until(`!!document.querySelector('#app input[type=password]')`);
await setVal('#app input[type=password]', code);
await clickText('#app button', 'Continue');
await until(`!!document.querySelector('#app input[type=url]')`);
await setVal('#app input[type=url]', 'https://id.example.test');
await setVal('#app input[type=text]', 'PQ Browser');
await clickText('#app button', 'Continue');
ok('key step', await until(`!!document.querySelector('#app textarea')`));
await setVal('#app textarea', fx('sealchat-priv.asc'));
await setVal('#app input[type=password]', info.passphrase);
await clickText('#app button', 'Unlock key');
ok('sign step shows the post-quantum subkey', await until(`[...document.querySelectorAll('dt')].some(d => d.textContent === 'Post-quantum')`, 30000));
await shot('pq-1-setup');
await clickText('#app button', 'Sign and create my Seal ID');
await until(`[...document.querySelectorAll('.modal button')].some(b => b.textContent === 'Sign with my loaded key')`);
await clickText('.modal button', 'Sign with my loaded key');
ok('Seal ID created', await until(`[...document.querySelectorAll('h1')].some(h => h.textContent === 'Your Seal ID is live')`));
const bundle = await (await fetch(base + '/api.php?a=bundle')).json();
ok('the public key sent at setup kept the subkey', bundle.fp === info.fp && JSON.stringify(php(bundle.keys[info.fp])) === JSON.stringify(php(fx('sealchat-pub.asc'))));
ok('no request carried the private key or passphrase', !posts.some(p => p.body.includes('PRIVATE KEY') || p.body.includes(info.passphrase)));

// --- profile page
await send('Page.navigate', { url: base + '/index.php' });
ok('profile shows the post-quantum mark', await until(`!!document.querySelector('.keyrow .badge.s-pq')`));
await shot('pq-2-profile');

// --- admin: mark, Your key card, save on this device, Back up your key
await send('Page.navigate', { url: base + '/admin.php' });
ok('admin header shows the mark', await until(`!!document.querySelector('.fp .badge.s-pq')`));
await clickText('.tab', 'Settings');
ok('Your key card shows it', await until(`/ML-KEM-768/.test(document.getElementById('yourkey')?.textContent || '')`));
// unlock in the tab (what the unlock dialog does), then use the real buttons
ok('key loaded in the tab', await ev(`(async () => { const m = await import('./assets/sign.js'); await m.signer.load(${JSON.stringify(fx('sealchat-priv.asc'))}, ${JSON.stringify(info.passphrase)}); return m.signer.pqCount() === 1; })()`));
await clickText('.tab', 'Settings');
await until(`!!document.getElementById('keystorage')`);
await until(`!!document.querySelector('#keystorage input[placeholder^="Passphrase (8"]')`);
await setVal('#keystorage input[placeholder^="Passphrase (8"]', 'device-pass-123');
await clickText('#keystorage button', 'Save with a passphrase');
ok('saved on this device', await until(`/Saved on this device/.test(document.getElementById('keystorage')?.textContent || '')`));
const saved = await ev(`(async () => { const ks = await import('./assets/keystore.js'); const D = JSON.parse(document.getElementById('sealid-data').textContent); return ks.deviceKey.unlock(D.url + '|' + D.fp, 'device-pass-123'); })()`);
ok('the saved key keeps the subkey', typeof saved === 'string' && await pqMaterial(saved, '') === await pqMaterial(fx('sealchat-priv.asc'), info.passphrase));
const inputs = `document.querySelectorAll('#keybackup input[type=password]')`;
await ev(`(() => { const p = ${inputs}; p[0].value = 'backup-pass-12345'; p[1].value = 'backup-pass-12345'; return true; })()`);
await clickText('#keybackup button', 'Download private key (encrypted)');
await wait(2500);
const dl = join(out, 'dl');
const file = readdirSync(dl).find(f => f.endsWith('-private.asc'));
ok('backup downloaded', !!file);
const backup = file ? readFileSync(join(dl, file), 'utf8') : '';
ok('backup keeps the subkey, locked with the new passphrase', !!file && await pqMaterial(backup, 'backup-pass-12345') === await pqMaterial(fx('sealchat-priv.asc'), info.passphrase));
ok('backup note mentions the subkey', /including its post-quantum subkey/.test(await ev(`document.getElementById('keybackup').textContent`)));
await ev(`document.getElementById('yourkey').scrollIntoView()`);
await wait(300);
await shot('pq-3-admin');
ok('no script errors', errs.length === 0, errs.join(' | '));
console.log(fails ? fails + ' FAILED' : 'all post-quantum browser checks passed');
ws.close(); proc.kill(); process.exit(fails ? 1 : 0);
