<?php
declare(strict_types=1);
/*
 * Private officer list — RB-FU-SIGNUP-1
 * Sign-up is name and phone number only (Adam, 2026-12-11): one list, in
 * filing order, never rearranged, and nobody is connected to anything
 * else by signing up. Records made under v1 stay in the ledger untouched.
 * Default officer: Ricky Cooper (Coop).
 *
 * Private access only: HTTPS + a long officer key stored OUTSIDE public_html
 * in ../david-private/officer.key (0600). The key is never in GitHub, never
 * in a URL, and never shown by this page. On first visit the key is created
 * in that private folder; an officer reads it once in Hostinger File Manager
 * and keeps it in a password manager. Read-only in v1.
 */
header('Cache-Control: no-store, no-cache, must-revalidate');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('X-Robots-Tag: noindex, nofollow');

function e($v): string { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }
function page(string $body, int $code = 200): void {
    http_response_code($code);
    echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">'
        . '<meta name="viewport" content="width=device-width,initial-scale=1">'
        . '<meta name="robots" content="noindex,nofollow"><title>Officer List</title>'
        . '<style>body{font-family:Arial,sans-serif;margin:0;background:#f6f3ec;color:#1c1c1c}'
        . '.wrap{max-width:900px;margin:0 auto;padding:24px 16px 48px}.card{background:#fff;border:1px solid #ddd3b8;'
        . 'border-radius:12px;padding:16px;margin:12px 0}.urgent{border:3px solid #b00020}.flag{color:#b00020;font-weight:bold}'
        . 'input{width:100%;font-size:17px;padding:12px;box-sizing:border-box}button{font-size:17px;font-weight:bold;padding:12px 20px;margin-top:10px}'
        . '.small{color:#555;font-size:14px}</style></head><body><div class="wrap">' . $body . '</div></body></html>';
    exit;
}
$host = preg_replace('/:\d+$/', '', $_SERVER['HTTP_HOST'] ?? '');
$isLocal = in_array($host, ['localhost', '127.0.0.1'], true);
if (!$isLocal && empty($_SERVER['HTTPS'])) page('<h1>Secure connection required.</h1>', 403);

$dataDir = getenv('DAVID_SIGNUP_DATA_DIR') ?: null;
if (!$dataDir) {
    if (basename(__DIR__) !== 'public_html') page('<h1>Not available.</h1>', 503);
    $dataDir = dirname(__DIR__) . '/david-private';
}
if (!is_dir($dataDir) && !@mkdir($dataDir, 0700, true) && !is_dir($dataDir)) page('<h1>Not available.</h1>', 503);
@chmod($dataDir, 0700);
$lockFh = fopen($dataDir . '/.lock', 'c');
if ($lockFh === false || !flock($lockFh, LOCK_EX)) page('<h1>Not available.</h1>', 503);

$keyFile = $dataDir . '/officer.key';
if (!is_file($keyFile)) {
    file_put_contents($keyFile, bin2hex(random_bytes(32)));
    @chmod($keyFile, 0600);
    page('<h1>Officer key created</h1><p>It is in the private folder outside the website '
        . '(<code>david-private/officer.key</code>). Read it once in Hostinger File Manager, '
        . 'keep it in a password manager, and never email or text it around. Then reload this page.</p>', 503);
}
$officerKey = trim((string)file_get_contents($keyFile));
if (strlen($officerKey) < 32) page('<h1>Not available.</h1>', 503);

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    page('<h1>Officer List</h1><p>Officers only. People\'s private information.</p>'
        . '<form method="post" autocomplete="off"><label>Officer key<input type="password" name="key" required></label>'
        . '<button type="submit">Open the list</button></form>');
}

/* Slow down guessing: 10 tries an hour per hashed address. */
$attemptsFile = $dataDir . '/officer-attempts.json';
$attempts = is_file($attemptsFile) ? json_decode((string)file_get_contents($attemptsFile), true) : [];
if (!is_array($attempts)) $attempts = [];
$now = time();
$ipHash = hash('sha256', $_SERVER['REMOTE_ADDR'] ?? 'unknown');
foreach ($attempts as $k => $t) {
    $attempts[$k] = array_values(array_filter(is_array($t) ? $t : [], fn($x) => is_int($x) && $x > $now - 3600));
    if (!$attempts[$k]) unset($attempts[$k]);
}
if (count($attempts[$ipHash] ?? []) >= 10) page('<h1>Too many tries. Wait an hour.</h1>', 429);
$attempts[$ipHash][] = $now;
file_put_contents($attemptsFile, json_encode($attempts));
@chmod($attemptsFile, 0600);

if (!hash_equals($officerKey, trim((string)($_POST['key'] ?? '')))) {
    page('<h1>That key is not right.</h1>', 403);
}

$davidKeyFile = $dataDir . '/david.key';
$davidKey = is_file($davidKeyFile) ? trim((string)file_get_contents($davidKeyFile)) : '';
function load_chain(string $file, string $key): array {
    if (!is_file($file)) return [];
    if (strlen($key) < 64) page('<h1>Record cannot be verified. Do not use it.</h1>', 503);
    $records = []; $prev = 'GENESIS';
    foreach (array_values(file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: []) as $i => $line) {
        $r = json_decode($line, true);
        if (!is_array($r) || ($r['seq'] ?? null) !== $i + 1 || ($r['prev_hash'] ?? null) !== $prev
            || !isset($r['hash'], $r['mac'])) page('<h1>Record cannot be verified. Do not use it.</h1>', 503);
        $unsigned = $r; unset($unsigned['hash'], $unsigned['mac']);
        $expect = hash('sha256', $prev . "\n" . json_encode($unsigned, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
        if (!hash_equals($expect, (string)$r['hash'])
            || !hash_equals(hash_hmac('sha256', $expect, $key), (string)$r['mac'])) {
            page('<h1>Record cannot be verified. Do not use it.</h1>', 503);
        }
        $prev = $r['hash']; $records[] = $r;
    }
    return $records;
}
$signups = load_chain($dataDir . '/signups.jsonl', $davidKey);   // already filing order
$donations = load_chain($dataDir . '/donations.jsonl', $davidKey);
flock($lockFh, LOCK_UN); fclose($lockFh);

$html = '<h1>Officer List</h1><p><strong>' . count($signups) . ' sign-ups, in the order they filed.</strong> '
    . 'Name and phone number only. Private — do not share or screenshot this list.</p>';
if (!$signups) $html .= '<div class="card">Nobody yet.</div>';
foreach ($signups as $r) {
    $html .= '<div class="card">'
        . '<h2>#' . e($r['seq']) . ' · ' . e($r['receipt']) . ' · ' . e($r['name']) . '</h2>'
        . '<p><strong>Phone:</strong> ' . e($r['phone']) . '</p>'
        . '<p class="small">Filed ' . e($r['at_utc']) . ' UTC · ledger ' . e(substr((string)$r['hash'], 0, 16)) . '…</p></div>';
}
$html .= '<h2 id="donations">Donation offers — ' . count($donations) . ', in the order they filed</h2>'
    . '<p class="small">Intent only. No payment was taken and no card or bank numbers were collected.</p>';
if (!$donations) $html .= '<div class="card">No donation offers yet.</div>';
foreach ($donations as $d) {
    $html .= '<div class="card"><h3>#' . e($d['seq']) . ' · ' . e($d['receipt']) . ' · ' . e($d['name']) . '</h3>'
        . '<p><strong>Wants to give:</strong> ' . e($d['donation_label']) . '<br>'
        . '<strong>Description:</strong> ' . e($d['description']) . '<br>'
        . '<strong>Phone:</strong> ' . e($d['phone'] ?: '(none given)') . '<br>'
        . '<strong>Email:</strong> ' . e($d['email'] ?: '(none given)') . '<br>'
        . '<strong>City:</strong> ' . e($d['city'] ?: '(not given)') . '</p>'
        . '<p class="small">Filed ' . e($d['at_utc']) . ' UTC · ledger ' . e(substr((string)$d['hash'], 0, 16)) . '…</p></div>';
}
page($html);
