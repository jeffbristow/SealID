<?php
/** 1.6.0: post-quantum subkeys (included by tests/run.php). Fixtures: tests/make-pq-fixtures.cjs (Seal Chat's own code). */
declare(strict_types=1);
require_once __DIR__ . '/../src/lib/chain.php';

$dir = __DIR__ . '/fixtures/pq';
$info = json_decode((string)file_get_contents("$dir/info.json"), true);
$fx = fn(string $n) => (string)file_get_contents("$dir/$n.asc");

$k = Pgp::readKey($fx('sealchat-pub'));
t('pq: Seal Chat key has one post-quantum subkey', count($k['pq']) === 1 && $k['pq'][0]['algo'] === 'ML-KEM-768 + X25519' && !$k['pq_retired']);
t('pq: the subkey is not a signer', count($k['signers']) === 1);
t('pq: classic copy (OpenPGP.js) has none', Pgp::readKey($fx('classic-pub'))['pq'] === []);

$r = Pgp::readKey($fx('renewed-pub'));
t('pq: renewed — new subkey active', array_column($r['pq'], 'fp') === $info['active']);
t('pq: renewed — old one retired (revoked)', count($r['pq_retired']) === 1 && $r['pq_retired'][0]['fp'] === $info['first'] && $r['pq_retired'][0]['retired'] === 'revoked');

$g = Pgp::readKey($fx('grafted-pub'));
t('pq: a subkey bound by ANOTHER key does not count', $g['pq'] === [] && $g['pq_retired'] === []);
$e = Pgp::readKey($fx('expired-pub'));
t('pq: expired subkey is retired', $e['pq'] === [] && ($e['pq_retired'][0]['retired'] ?? '') === 'expired');
t('pq: subkey bound for signing only does not count', Pgp::readKey($fx('signonly-pub'))['pq'] === []);
$v = Pgp::readKey($fx('valid-expiring-pub'));
t('pq: subkey with a future expiry counts', count($v['pq']) === 1 && $v['pq'][0]['expires'] > time());

// merging copies of the same key
$m = Pgp::mergeKeys($fx('classic-pub'), $fx('sealchat-pub'));
$mk = Pgp::readKey($m);
t('merge: classic + Seal Chat copy → has the subkey', $mk['fp'] === $info['fp'] && count($mk['pq']) === 1);
t('merge: an older copy never removes it', count(Pgp::readKey(Pgp::mergeKeys($fx('sealchat-pub'), $fx('classic-pub')))['pq']) === 1);
t('merge: is stable', Pgp::mergeKeys($m, $fx('classic-pub')) === $m && Pgp::mergeKeys($m, $m) === $m);
$mr = Pgp::readKey(Pgp::mergeKeys($fx('sealchat-pub'), $fx('renewed-pub')));
t('merge: a renewal brings the new subkey and the revocation', array_column($mr['pq'], 'fp') === $info['active'] && count($mr['pq_retired']) === 1);
try { Pgp::mergeKeys($fx('sealchat-pub'), $fx('expired-pub')); t('merge: different keys refused', false); }
catch (PgpError $e) { t('merge: different keys refused', str_contains($e->getMessage(), 'different keys')); }
try { Pgp::mergeKeys($fx('sealchat-pub'), $fx('sealchat-priv')); t('merge: private key refused', false); }
catch (PgpError $e) { t('merge: private key refused', str_contains($e->getMessage(), 'PRIVATE')); }
t('merge: user IDs and signatures still verify', $mk['uids'] === Pgp::readKey($fx('sealchat-pub'))['uids'] && !$mk['revoked']);

t('key update text', Chain::keyUpdateText('https://id.example.test', 'AB', 5, 'cd') === 'sealid-key-update-v1|https://id.example.test|AB|5|cd');
echo "  ok   pq           Seal Chat subkeys: active, retired, grafted, expired, merged\n";
