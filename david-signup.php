<?php
declare(strict_types=1);
/*
 * DAVID sign-up gate for thefelonsunion.com — RB-FU-SIGNUP-1 v2 (sign-up)
 *
 * Honest scope: this is a deterministic David rulebook endpoint written in
 * PHP for Hostinger shared hosting. It is NOT the promoted Rust build
 * running on the server. Same design rules: David judges first, fail-closed,
 * single receipt per accepted sign-up, hash-chained ledger, private record,
 * public count only.
 *
 * Adam, 2026-12-11: sign-up is name and phone number only. It connects
 * the person to nothing else — no resources list, needs, lines, SNAP or
 * insurance on sign-up. Receipt, public count and the private officer list
 * only. Records made under v1 stay in the ledger untouched.
 *
 * Deploy: this file in public_html. Private data is
 * created OUTSIDE public_html in ../david-private (0700). If that cannot be
 * done, the endpoint refuses everything (fail-closed) rather than store
 * people's information where the web can read it.
 * No dues. No payment. Nothing is promised.
 */

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');

const RULEBOOK = 'RB-FU-SIGNUP-1 v1';
const OFFICER_TO = 'rickycooper061@gmail.com';
const RESOURCE_OFFICER = 'Ricky Cooper (Coop)'; // default until resource officers are named
const OFFICER_CC = 'mobilemechanic00123@gmail.com, Yfte@trustactions.pro';
const FROM_ADDR = 'contact@thefelonsunion.com';
const MAX_BODY = 16384;
const RATE_PER_HOUR = 30; // sign-ups + connect requests; shelters share addresses
const RATE_PER_DAY = 80;

function out(int $code, array $body): void {
    http_response_code($code);
    echo json_encode($body, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}
function deny(int $code, string $message): void {
    out($code, ['ok' => false, 'message' => $message]);
}
function canonical(array $a): string {
    return json_encode($a, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
}
function clean_text($v, int $max): ?string {
    if (!is_string($v)) return null;
    $v = preg_replace('/\s+/u', ' ', $v);
    if ($v === null) return null;
    $v = trim($v);
    if (preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', $v)) return null;
    if (mb_strlen($v) > $max) return null;
    return $v;
}
function has_url(string $s): bool {
    return (bool)preg_match('#(https?://|www\.)#i', $s);
}

/* ---------- private storage, outside the web root or nothing ---------- */
$dataDir = getenv('DAVID_SIGNUP_DATA_DIR') ?: null;
if (!$dataDir) {
    if (basename(__DIR__) !== 'public_html') {
        deny(503, 'Sign-up is not available right now. Please call or text (614) 569-6740.');
    }
    $dataDir = dirname(__DIR__) . '/david-private';
}
if (!is_dir($dataDir)) {
    if (!@mkdir($dataDir, 0700, true) && !is_dir($dataDir)) {
        deny(503, 'Sign-up is not available right now. Please call or text (614) 569-6740.');
    }
}
@chmod($dataDir, 0700);
if (!is_writable($dataDir)) {
    deny(503, 'Sign-up is not available right now. Please call or text (614) 569-6740.');
}

$lockFh = fopen($dataDir . '/.lock', 'c');
if ($lockFh === false || !flock($lockFh, LOCK_EX)) {
    deny(503, 'Sign-up is not available right now. Please call or text (614) 569-6740.');
}
@chmod($dataDir . '/.lock', 0600);

/* Private key: made here on first run, never leaves this folder. */
$keyFile = $dataDir . '/david.key';
if (!is_file($keyFile)) {
    if (file_put_contents($keyFile, bin2hex(random_bytes(32))) === false) {
        deny(503, 'Sign-up is not available right now. Please call or text (614) 569-6740.');
    }
    @chmod($keyFile, 0600);
}
$key = trim((string)file_get_contents($keyFile));
if (strlen($key) < 64) {
    deny(503, 'Sign-up is not available right now. Please call or text (614) 569-6740.');
}

/* ---------- hash-chained ledger: verify whole chain or refuse ---------- */
$ledgerFile = $dataDir . '/signups.jsonl';
function load_ledger(string $file, string $key): array {
    if (!is_file($file)) return [];
    $lines = array_values(file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: []);
    $records = [];
    $prev = 'GENESIS';
    foreach ($lines as $i => $line) {
        $r = json_decode($line, true);
        if (!is_array($r) || ($r['seq'] ?? null) !== $i + 1 || ($r['prev_hash'] ?? null) !== $prev
            || !isset($r['hash'], $r['mac'])) {
            deny(503, 'Sign-up is not available right now. Please call or text (614) 569-6740.');
        }
        $unsigned = $r;
        unset($unsigned['hash'], $unsigned['mac']);
        $expect = hash('sha256', $prev . "\n" . canonical($unsigned));
        if (!hash_equals($expect, (string)$r['hash'])
            || !hash_equals(hash_hmac('sha256', $expect, $key), (string)$r['mac'])) {
            deny(503, 'Sign-up is not available right now. Please call or text (614) 569-6740.');
        }
        $prev = $r['hash'];
        $records[] = $r;
    }
    return $records;
}
$records = load_ledger($ledgerFile, $key);
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

/* ---------- public count only: no names, no times, nothing else ---------- */
if ($method === 'GET') {
    out(200, ['ok' => true, 'count' => count($records)]);
}
if ($method !== 'POST') deny(405, 'Method not allowed.');

/* ---------- David judges the proposal ---------- */
$host = $_SERVER['HTTP_HOST'] ?? '';
$isLocal = in_array(preg_replace('/:\d+$/', '', $host), ['localhost', '127.0.0.1'], true);
if (!$isLocal && empty($_SERVER['HTTPS'])) deny(403, 'Secure connection required.');
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if ($origin === '' || parse_url($origin, PHP_URL_HOST) !== preg_replace('/:\d+$/', '', $host)) {
    deny(403, 'Please sign up from the union website.');
}
if (stripos($_SERVER['CONTENT_TYPE'] ?? '', 'application/json') !== 0) deny(415, 'Invalid sign-up.');
$raw = file_get_contents('php://input', false, null, 0, MAX_BODY + 1);
if ($raw === false || strlen($raw) > MAX_BODY) deny(413, 'Invalid sign-up.');
$in = json_decode($raw, true);
if (!is_array($in)) deny(400, 'Invalid sign-up.');

/* Rate limit by hashed address (the address itself is never stored). */
$ipHash = hash_hmac('sha256', $_SERVER['REMOTE_ADDR'] ?? 'unknown', $key);
$rateFile = $dataDir . '/rate.json';
$rate = is_file($rateFile) ? json_decode((string)file_get_contents($rateFile), true) : [];
if (!is_array($rate)) $rate = [];
$now = time();
foreach ($rate as $k => $times) {
    $rate[$k] = array_values(array_filter(is_array($times) ? $times : [], fn($t) => is_int($t) && $t > $now - 86400));
    if (!$rate[$k]) unset($rate[$k]);
}
$mine = $rate[$ipHash] ?? [];
$lastHour = count(array_filter($mine, fn($t) => $t > $now - 3600));
if ($lastHour >= RATE_PER_HOUR || count($mine) >= RATE_PER_DAY) {
    deny(429, 'Too many tries. Please call or text (614) 569-6740 and we will sign you up by phone.');
}
$mine[] = $now;
$rate[$ipHash] = $mine;
file_put_contents($rateFile, canonical($rate));
@chmod($rateFile, 0600);


function send_mail(string $to, string $subject, string $body, string $cc = '', string $replyTo = ''): bool {
    if (getenv('DAVID_SIGNUP_DISABLE_MAIL') === '1') return false;
    $headers = ['From: F.E.L.O.N.S. Union <' . FROM_ADDR . '>',
        'Content-Type: text/plain; charset=UTF-8', 'Content-Transfer-Encoding: 8bit'];
    if ($cc !== '') $headers[] = 'Cc: ' . $cc;
    if ($replyTo !== '') $headers[] = 'Reply-To: ' . $replyTo;
    return @mail($to, $subject, $body, implode("\r\n", $headers));
}

/* Donation intent only. This takes no money and must never receive card,
 * bank or account numbers. The offer is ledgered privately and officers are
 * told immediately; online giving waits for the union's own account link. */
if (($in['action'] ?? null) === 'donation_intent') {
    if (!empty($in['website'])) deny(422, 'Invalid donation offer.');
    $started = $in['started_at'] ?? null;
    if (!is_numeric($started)) deny(422, 'Please reload the page and try again.');
    $elapsed = $now * 1000 - (float)$started;
    if ($elapsed < 1500 || $elapsed > 2 * 3600 * 1000) deny(422, 'Please reload the page and try again.');
    if (($in['consent'] ?? null) !== true) deny(422, 'Please check the box so the union can contact you.');
    $donorName = clean_text($in['name'] ?? null, 100);
    if ($donorName === null || mb_strlen($donorName) < 2 || has_url($donorName) || preg_match('/[<>]/', $donorName)) {
        deny(422, 'Please enter your full name.');
    }
    $donorPhoneRaw = clean_text($in['phone'] ?? '', 30);
    $donorEmail = clean_text($in['email'] ?? '', 254);
    if ($donorPhoneRaw === null || $donorEmail === null
        || ($donorEmail !== '' && filter_var($donorEmail, FILTER_VALIDATE_EMAIL) === false)) {
        deny(422, 'Please check your phone and email.');
    }
    $donorEmail = mb_strtolower($donorEmail);
    $donorPhone = '';
    if ($donorPhoneRaw !== '') {
        $digits = preg_replace('/\D+/', '', $donorPhoneRaw);
        if (strpos($donorPhoneRaw, '+') === 0 && strpos($digits, '1') !== 0) {
            if (strlen($digits) < 8 || strlen($digits) > 15) deny(422, 'Please check your phone number.');
            $donorPhone = '+' . $digits;
        } else {
            if (strlen($digits) === 11 && $digits[0] === '1') $digits = substr($digits, 1);
            if (strlen($digits) !== 10 || $digits[0] === '0' || $digits[0] === '1'
                || $digits[3] === '0' || $digits[3] === '1'
                || preg_match('/^(\d)\1{9}$/', $digits)
                || preg_match('/^\d{3}55501\d\d$/', $digits)) {
                deny(422, 'Please check your phone number.');
            }
            $donorPhone = '+1' . $digits;
        }
    }
    if ($donorPhone === '' && $donorEmail === '') deny(422, 'Please give a phone number or an email so an officer can reach you.');
    $donationType = $in['donation_type'] ?? null;
    $donationTypes = [
        'money' => 'Money (officer will explain the union route)',
        'items' => 'Items / furniture / household goods',
        'vehicle' => 'Vehicle',
        'work_clothes' => 'Work clothes / boots',
        'tools' => 'Tools',
        'other' => 'Other',
    ];
    if (!is_string($donationType) || !isset($donationTypes[$donationType])) deny(422, 'Please choose what you want to give.');
    $donorCity = clean_text($in['city'] ?? '', 100);
    $description = clean_text($in['description'] ?? null, 1000);
    if ($donorCity === null || has_url($donorCity)) deny(422, 'Please check your city and state.');
    if ($description === null || mb_strlen($description) < 3
        || preg_match_all('#(https?://|www\.)#i', $description) > 1) {
        deny(422, 'Please say what you want to give.');
    }
    if (preg_match('/(?:\d[ -]?){13,}/', $description)
        || preg_match('/\b(card number|bank account|routing number|social security|password|pin)\b/i', $description)) {
        deny(422, 'Do not put card, bank, account or Social Security numbers here. An officer will contact you.');
    }
    $donationsFile = $dataDir . '/donations.jsonl';
    $donations = load_ledger($donationsFile, $key);
    $donationSeq = count($donations) + 1;
    $donationReceipt = 'DON-' . str_pad((string)$donationSeq, 4, '0', STR_PAD_LEFT);
    $donation = [
        'seq' => $donationSeq,
        'receipt' => $donationReceipt,
        'rulebook' => RULEBOOK,
        'at_utc' => gmdate('Y-m-d\TH:i:s\Z'),
        'name' => $donorName,
        'phone' => $donorPhone,
        'email' => $donorEmail,
        'city' => $donorCity,
        'donation_type' => $donationType,
        'donation_label' => $donationTypes[$donationType],
        'description' => $description,
        'consent_contact' => true,
        'payment_taken' => false,
        'assigned_resource_officer' => RESOURCE_OFFICER,
        'ip_hash' => $ipHash,
        'prev_hash' => $donations ? $donations[count($donations) - 1]['hash'] : 'GENESIS',
    ];
    $donation['hash'] = hash('sha256', $donation['prev_hash'] . "\n" . canonical($donation));
    $donation['mac'] = hash_hmac('sha256', $donation['hash'], $key);
    if (file_put_contents($donationsFile, canonical($donation) . "\n", FILE_APPEND) === false) {
        deny(503, 'That could not be recorded. Please call or text (614) 569-6740.');
    }
    @chmod($donationsFile, 0600);
    flock($lockFh, LOCK_UN); fclose($lockFh);
    $donationMail = send_mail(OFFICER_TO, 'Donation offer - ' . $donationReceipt . ' - ' . $donationTypes[$donationType],
        "Donation intent on the record. No payment was taken and no card or bank numbers were collected.\n\n"
        . "Receipt: $donationReceipt\nName: $donorName\nPhone: " . ($donorPhone ?: '(none given)')
        . "\nEmail: " . ($donorEmail ?: '(none given)') . "\nCity: " . ($donorCity ?: '(not given)')
        . "\nWants to give: {$donationTypes[$donationType]}\nDescription: $description\n"
        . "Consent to contact: yes\nRecorded (UTC): {$donation['at_utc']}\nLedger hash: {$donation['hash']}\n",
        OFFICER_CC, $donorEmail);
    if (!$donationMail && getenv('DAVID_SIGNUP_DISABLE_MAIL') !== '1') {
        @file_put_contents($dataDir . '/mail-failures.jsonl', canonical([
            'at_utc' => gmdate('Y-m-d\TH:i:s\Z'), 'receipt' => $donationReceipt,
            'officer_mail_accepted' => false, 'welcome_mail_accepted' => false,
        ]) . "\n", FILE_APPEND);
        @chmod($dataDir . '/mail-failures.jsonl', 0600);
    }
    out(201, ['ok' => true, 'receipt' => $donationReceipt,
        'message' => 'Thank you. Your donation offer is on the record and an officer has been told. No payment was taken.']);
}

/* ---------- sign-up: name and phone number only ---------- */
if (isset($in['action'])) deny(422, 'Invalid sign-up.');
if (!empty($in['website'])) deny(422, 'Invalid sign-up.');           // honeypot
/* No timing trap: a person who fills in two boxes fast is still a person.
 * Honeypot and the rate limit above stay. The page says plainly, with no
 * checkbox: "By signing up you agree we can contact you." */

$name = clean_text($in['name'] ?? null, 100);
if ($name === null || mb_strlen($name) < 2 || has_url($name) || preg_match('/[<>]/', $name)) {
    deny(422, 'Please enter your full name.');
}
$phoneRaw = clean_text($in['phone'] ?? null, 30);
if ($phoneRaw === null) deny(422, 'Please enter your phone number.');
$digits = preg_replace('/\D+/', '', $phoneRaw);
if (strpos($phoneRaw, '+') === 0 && strpos($digits, '1') !== 0) {
    if (strlen($digits) < 8 || strlen($digits) > 15) deny(422, 'Please check your phone number.');
    $phone = '+' . $digits;
} else {
    if (strlen($digits) === 11 && $digits[0] === '1') $digits = substr($digits, 1);
    if (strlen($digits) !== 10 || $digits[0] === '0' || $digits[0] === '1'
        || $digits[3] === '0' || $digits[3] === '1'
        || preg_match('/^(\d)\1{9}$/', $digits)
        || preg_match('/^\d{3}55501\d\d$/', $digits)) {
        deny(422, 'Please check your phone number.');
    }
    $phone = '+1' . $digits;
}

/* Duplicate phone: no second record. Records made under v1 count too. */
foreach ($records as $r) {
    if (($r['phone'] ?? '') === $phone) {
        deny(409, 'That phone number is already signed up. You are on the record — call or text (614) 569-6740 if you need us.');
    }
}

/* ---------- allowed: one receipt, one ledger line ---------- */
$seq = count($records) + 1;
$receipt = 'FU-' . str_pad((string)$seq, 4, '0', STR_PAD_LEFT);
$record = [
    'seq' => $seq,
    'receipt' => $receipt,
    'rulebook' => 'RB-FU-SIGNUP-1 v2',
    'at_utc' => gmdate('Y-m-d\TH:i:s\Z'),
    'name' => $name,
    'phone' => $phone,
    'consent_contact' => true,
    'assigned_resource_officer' => RESOURCE_OFFICER,
    'queue_order' => $seq,
    'ip_hash' => $ipHash,
    'prev_hash' => $records ? $records[count($records) - 1]['hash'] : 'GENESIS',
];
$record['hash'] = hash('sha256', $record['prev_hash'] . "\n" . canonical($record));
$record['mac'] = hash_hmac('sha256', $record['hash'], $key);
$fh = fopen($ledgerFile, 'a');
if ($fh === false || fwrite($fh, canonical($record) . "\n") === false) {
    deny(503, 'Sign-up is not available right now. Please call or text (614) 569-6740.');
}
fflush($fh);
if (function_exists('fsync')) fsync($fh);
fclose($fh);
@chmod($ledgerFile, 0600);
flock($lockFh, LOCK_UN);
fclose($lockFh);

/* Name and number to Coop, immediately. Adam and Cash copied. */
$officerAccepted = send_mail(OFFICER_TO, 'New sign-up - ' . $receipt,
    "New sign-up.\n\n"
    . "Receipt: $receipt\nName: $name\nPhone: $phone\n"
    . "Place on the officer list (filing order): $seq\n"
    . "Recorded (UTC): " . $record['at_utc'] . "\nLedger hash: " . $record['hash'] . "\n",
    OFFICER_CC);

if (!$officerAccepted && getenv('DAVID_SIGNUP_DISABLE_MAIL') !== '1') {
    // The ledger is the record; a failed email is logged privately, never hidden.
    @file_put_contents($dataDir . '/mail-failures.jsonl', canonical([
        'at_utc' => gmdate('Y-m-d\TH:i:s\Z'), 'receipt' => $receipt,
        'officer_mail_accepted' => $officerAccepted,
    ]) . "\n", FILE_APPEND);
    @chmod($dataDir . '/mail-failures.jsonl', 0600);
}

out(201, [
    'ok' => true,
    'receipt' => $receipt,
    'count' => $seq,
]);
