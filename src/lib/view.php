<?php
/**
 * Seal ID — shared HTML (Seal family look: dark slate + sealed green).
 */
declare(strict_types=1);

function page_start(string $title, array $o = []): void
{
    send_page_headers($o['wasm'] ?? false);
    $v = h(SEALID_VERSION);
    $desc = h($o['description'] ?? 'Seal ID — self-hosted identity proofs signed with OpenPGP.');
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        . '<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">'
        . '<meta name="color-scheme" content="dark">'
        . '<title>' . h($title) . '</title>'
        . '<meta name="description" content="' . $desc . '">'
        . ($o['noindex'] ?? false ? '<meta name="robots" content="noindex">' : '')
        . '<link rel="icon" type="image/svg+xml" href="assets/seal-id.svg">'
        . '<link rel="stylesheet" href="assets/site.css?v=' . $v . '">'
        // 1.2.2: an import map gives every module the version tag, including the ones that
        // modules import from each other (./sign.js, ./keystore.js …). Without it a CDN such as
        // Cloudflare keeps serving the previous version's helpers after an update.
        . '<script type="importmap" nonce="' . h(csp_nonce()) . '">' . asset_import_map() . '</script>'
        . ($o['head'] ?? '')
        . '</head><body class="' . h($o['body_class'] ?? '') . '">';
    echo '<header class="topbar"><div class="wrap row between">'
        . '<a class="brand" href="./"><img src="assets/seal-id.svg" alt="" width="34" height="34"><span>Seal ID</span></a>'
        . '<nav class="nav">' . ($o['nav'] ?? '') . '</nav></div></header>';
}

/** {"imports": {"./assets/x.js": "./assets/x.js?v=<version>"}} for every script in assets/. */
function asset_import_map(): string
{
    $map = [];
    foreach (array_merge(glob(SEALID_ROOT . '/assets/*.js') ?: [], glob(SEALID_ROOT . '/assets/*.mjs') ?: []) as $f) {
        $n = basename($f);
        $map['./assets/' . $n] = './assets/' . $n . '?v=' . SEALID_VERSION;
    }
    return json_encode(['imports' => (object)$map], JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP);
}

function page_end(array $modules = [], array $data = []): void
{
    echo '<footer class="footer"><div class="wrap row between small muted">'
        . '<span><img src="assets/seal-id.svg" alt="" width="20" height="20" class="inline-logo"> Seal ID ' . h(SEALID_VERSION) . ' — self-hosted identity proofs</span>'
        . '<span><a href="' . h(SEALID_REPO) . '" target="_blank" rel="noopener">Open source</a> · part of the Seal family with Seal Post and Seal Chat</span>'
        . '</div></footer>';
    if ($data) {
        echo '<script type="application/json" id="sealid-data" nonce="' . h(csp_nonce()) . '">'
            . json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP)
            . '</script>';
    }
    foreach ($modules as $m) {
        echo '<script type="module" src="assets/' . h($m) . '?v=' . h(SEALID_VERSION) . '" nonce="' . h(csp_nonce()) . '"></script>';
    }
    echo '</body></html>';
}

/** Fingerprint in groups of four; the last 16 characters (the key ID) highlighted. */
function fp_html(?string $fp): string
{
    if (!$fp) return '';
    $g = str_split($fp, 4);
    $tail = array_splice($g, -4);
    return '<span class="fp"><span class="fp-head">' . h(implode(' ', $g)) . '</span> <b>' . h(implode(' ', $tail)) . '</b></span>';
}

/**
 * 1.6.0: the post-quantum mark — the key has a usable post-quantum ENCRYPTION
 * subkey bound by its main key. $pq: list from Pgp::readKey()['pq'].
 */
function pq_badge(array $pq): string
{
    if (!$pq) return '';
    $p = $pq[count($pq) - 1];
    $t = 'This key has a post-quantum encryption subkey (' . $p['algo'] . ', RFC 9980), signed onto the key by its main key: '
        . 'messages encrypted to it stay private even against a future quantum computer. Subkey …' . substr($p['fp'], -16)
        . ($p['expires'] ? ', valid until ' . gmdate('Y-m-d', $p['expires']) : '') . '. This Seal ID’s own signatures use the main key.';
    return '<span class="badge s-pq" title="' . h($t) . '"><span aria-hidden="true">🛡</span> Post-quantum encryption</span>';
}

function status_badge(string $status, string $title = ''): string
{
    return '<span class="badge s-' . h($status) . '"' . ($title !== '' ? ' title="' . h($title) . '"' : '') . '>' . h(status_label($status)) . '</span>';
}

function ago(int $ts): string
{
    if ($ts <= 0) return 'never';
    $d = time() - $ts;
    if ($d < 90) return 'just now';
    if ($d < 5400) return round($d / 60) . ' minutes ago';
    if ($d < 129600) return round($d / 3600) . ' hours ago';
    if ($d < 86400 * 45) return round($d / 86400) . ' days ago';
    return date('j M Y', $ts);
}

/**
 * 1.3.0: the icon for a proof — the platform's logo (tinted with the accent green),
 * the Seal Chat logo, a domain's favicon (fetched and cached by this server) or a globe.
 */
function service_icon(string $service, ?string $favicon = null): string
{
    $v = h(SEALID_VERSION);
    if ($service === 'sealchat') return '<img class="svc-img" src="assets/sealchat.png?v=' . $v . '" alt="Seal Chat">';
    if (in_array($service, ['web', 'dns'], true)) {
        return $favicon ? '<img class="svc-img" src="' . h($favicon) . '" alt="">'
            : '<svg class="svc-ico" aria-hidden="true"><use href="assets/icons.svg?v=' . $v . '#globe"/></svg>';
    }
    if (in_array($service, ['x', 'facebook', 'github', 'mastodon', 'bluesky', 'reddit', 'youtube', 'hackernews'], true)) {
        return '<svg class="svc-ico" aria-hidden="true"><use href="assets/icons.svg?v=' . $v . '#' . $service . '"/></svg>';
    }
    return h(service_letter($service));
}

/** 1.3.0: a Seal Chat ID is long — show "Seal Chat" with the full ID on hover / focus (and copy on click). */
function sealchat_handle_html(string $handle): string
{
    $fp = substr($handle, strrpos($handle, ':') + 1);
    return '<span class="tip" tabindex="0" data-tip="' . h($handle) . '" data-copy="' . h($handle) . '">Seal Chat ID <span class="mono faint small">…' . h(substr($fp, -8)) . '</span></span>';
}

function service_letter(string $service): string
{
    return [
        'web' => 'W', 'dns' => 'D', 'github' => 'GH', 'x' => 'X', 'mastodon' => 'M', 'bluesky' => 'B',
        'hackernews' => 'Y', 'reddit' => 'R', 'youtube' => 'YT', 'facebook' => 'F', 'sealchat' => 'SC',
    ][$service] ?? strtoupper(substr($service, 0, 1));
}
