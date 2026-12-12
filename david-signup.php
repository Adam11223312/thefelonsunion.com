<?php
declare(strict_types=1);
/*
 * DAVID sign-up gate for thefelonsunion.com — RB-FU-SIGNUP-1 v1
 *
 * Honest scope: this is a deterministic David rulebook endpoint written in
 * PHP for Hostinger shared hosting. It is NOT the promoted Rust build
 * running on the server. Same design rules: David judges first, fail-closed,
 * single receipt per accepted sign-up, hash-chained ledger, private record,
 * public count only.
 *
 * Deploy: this file + david-resources.php in public_html. Private data is
 * created OUTSIDE public_html in ../david-private (0700). If that cannot be
 * done, the endpoint refuses everything (fail-closed) rather than store
 * people's information where the web can read it.
 * No dues. No payment. No job, bed, voucher or benefit is promised.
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

require_once __DIR__ . '/david-lines.php';

/* Resources with stable ids, plus warming / SNAP data. */
$categories = require __DIR__ . '/david-resources.php';
foreach ($categories as $ci => $c) {
    foreach ($c['resources'] as $ri => $r) $categories[$ci]['resources'][$ri]['id'] = $c['key'] . '-' . ($ri + 1);
}
$actionData = require __DIR__ . '/david-actions-data.php';
$actionsFile = $dataDir . '/actions.jsonl';
$appendAction = function (string $type, string $receipt, array $detail) use ($actionsFile, $key): array {
    $existing = load_ledger($actionsFile, $key);
    $a = [
        'seq' => count($existing) + 1,
        'type' => $type,
        'receipt' => $receipt,
        'rulebook' => RULEBOOK,
        'at_utc' => gmdate('Y-m-d\TH:i:s\Z'),
        'detail' => $detail,
        'prev_hash' => $existing ? $existing[count($existing) - 1]['hash'] : 'GENESIS',
    ];
    $a['hash'] = hash('sha256', $a['prev_hash'] . "\n" . canonical($a));
    $a['mac'] = hash_hmac('sha256', $a['hash'], $key);
    if (file_put_contents($actionsFile, canonical($a) . "\n", FILE_APPEND) === false) {
        deny(503, 'That could not be recorded. Please call or text (614) 569-6740.');
    }
    @chmod($actionsFile, 0600);
    return $a;
};

/* Per-resource referral request. Token was given only to the signer.
 * No resource in the verified list publishes a referral email we can send
 * people's information to, so nothing is emailed to a resource: the request
 * is ledgered, officers are told immediately, and the person gets the
 * resource's direct official channel. */
if (($in['action'] ?? null) === 'referral') {
    if (($in['consent'] ?? null) !== true) deny(422, 'Consent is required.');
    $receiptIn = is_string($in['receipt'] ?? null) ? $in['receipt'] : '';
    $tokenIn = is_string($in['token'] ?? null) ? $in['token'] : '';
    $person = null;
    foreach ($records as $r) if (($r['receipt'] ?? '') === $receiptIn) $person = $r;
    if (!$person || $tokenIn === '' || !hash_equals((string)($person['action_token_hash'] ?? ''), hash('sha256', $tokenIn))) {
        deny(403, 'Please sign up first, or call or text (614) 569-6740.');
    }
    $found = null; $foundCat = null;
    foreach ($categories as $c) foreach ($c['resources'] as $r) {
        if ($r['id'] === ($in['resource_id'] ?? null)) { $found = $r; $foundCat = $c['label']; }
    }
    if (!$found) deny(422, 'Unknown resource.');
    foreach (load_ledger($actionsFile, $key) as $a) {
        if ($a['type'] === 'referral_request' && $a['receipt'] === $receiptIn
            && ($a['detail']['resource_id'] ?? '') === $found['id']) {
            deny(409, 'That request is already on the record. An officer has it.');
        }
    }
    $appendAction('referral_request', $receiptIn, [
        'resource_id' => $found['id'], 'resource' => $found['name'], 'category' => $foundCat,
        'consent_share' => true, 'channel' => 'officer_follow_up_no_verified_referral_email',
    ]);
    flock($lockFh, LOCK_UN); fclose($lockFh);
    send_mail(OFFICER_TO, 'Connect them - ' . $receiptIn . ' - ' . $found['name'],
        "Consented referral request.\n\nReceipt: $receiptIn\nName: {$person['name']}\nPhone: {$person['phone']}\nEmail: "
        . ($person['email'] ?: '(none given)') . "\nResource: {$found['name']} ($foundCat)\nResource phone: {$found['phone']}\n"
        . "Resource link: {$found['link']}\n\nNo verified referral email is on file for this resource, so David did not send their information anywhere. Officer follow-up: contact the person, then connect them through the official channel above. Nothing is promised.\n",
        OFFICER_CC, (string)$person['email']);
    out(201, ['ok' => true, 'message' => 'On the record. An officer has been told to connect you. You can also contact them directly: '
        . $found['name'] . ' - ' . $found['phone'] . ($found['link'] ? ' - ' . $found['link'] : '')]);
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

if (!empty($in['website'])) deny(422, 'Invalid sign-up.');           // honeypot
$started = $in['started_at'] ?? null;                                // ms since epoch
if (!is_numeric($started)) deny(422, 'Please reload the page and try again.');
$elapsed = $now * 1000 - (float)$started;
if ($elapsed < 1500 || $elapsed > 2 * 3600 * 1000) deny(422, 'Please reload the page and try again.');
if (($in['consent'] ?? null) !== true) deny(422, 'Please check the box so the union can contact you.');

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
$email = clean_text($in['email'] ?? '', 254);
if ($email === null || ($email !== '' && filter_var($email, FILTER_VALIDATE_EMAIL) === false)) {
    deny(422, 'Please check your email, or leave it blank.');
}
$email = mb_strtolower($email);
$city = clean_text($in['city'] ?? '', 100);
if ($city === null || has_url($city)) deny(422, 'Please check your city and state.');
$interest = $in['interest'] ?? null;
if (!in_array($interest, ['JOIN', 'VOLUNTEER', 'BOTH', 'RESOURCES'], true)) deny(422, 'Please choose what you want to do.');
$reach = $in['reach'] ?? null;
if (!in_array($reach, ['Text me', 'Call me', 'Email me'], true)) deny(422, 'Please choose the best way to reach you.');
if ($reach === 'Email me' && $email === '') deny(422, 'You picked email — please add your email address.');
$note = clean_text($in['note'] ?? '', 1000);
if ($note === null || preg_match_all('#(https?://|www\.)#i', $note) > 1) deny(422, 'Please shorten your note.');

$validKeys = array_column($categories, 'key');
$needsIn = $in['needs'] ?? [];
if (!is_array($needsIn) || count($needsIn) > count($validKeys)
    || array_filter($needsIn, fn($x) => !is_string($x))) deny(422, 'Please check what you need.');
$needs = [];
foreach ($validKeys as $k) {                       // fixed rulebook order, no duplicates
    if (in_array($k, $needsIn, true)) $needs[] = $k;
}
if (count($needs) !== count(array_unique($needsIn))) deny(422, 'Please check what you need.');

$urgentCold = $in['urgent_cold'] ?? false;
$snapHelp = $in['snap_help'] ?? false;
$insuranceHelp = $in['insurance_help'] ?? false;
if (!is_bool($urgentCold) || !is_bool($snapHelp) || !is_bool($insuranceHelp)) deny(422, 'Invalid sign-up.');

/* Duplicate phone or email: no second record, and we do not say which. */
foreach ($records as $r) {
    if (($r['phone'] ?? '') === $phone || ($email !== '' && ($r['email'] ?? '') === $email)) {
        deny(409, 'We could not add a new sign-up with that contact information. If you already signed up, you are on the record — call or text (614) 569-6740 and an officer will help.');
    }
}

/* ---------- allowed: one receipt, one ledger line ---------- */
$seq = count($records) + 1;
$receipt = 'FU-' . str_pad((string)$seq, 4, '0', STR_PAD_LEFT);
$actionToken = bin2hex(random_bytes(24));
$record = [
    'seq' => $seq,
    'receipt' => $receipt,
    'rulebook' => RULEBOOK,
    'at_utc' => gmdate('Y-m-d\TH:i:s\Z'),
    'name' => $name,
    'phone' => $phone,
    'email' => $email,
    'city' => $city,
    'interest' => $interest,
    'reach' => $reach,
    'needs' => $needs,
    'note' => $note,
    'consent_contact' => true,
    'urgent_cold' => $urgentCold,
    'snap_help' => $snapHelp,
    'insurance_help' => $insuranceHelp,
    'assigned_resource_officer' => RESOURCE_OFFICER,
    'queue_order' => $seq,
    'action_token_hash' => hash('sha256', $actionToken),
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
$appendAction('signup_accepted', $receipt, ['needs' => $needs, 'interest' => $interest]);
if ($urgentCold) $appendAction('urgent_shelter_request', $receipt, ['bed_promised' => false, 'given' => 'homeless_hotline_and_warming_list']);
if ($insuranceHelp) $appendAction('insurance_help_request', $receipt, ['channel' => 'official_medicaid_marketplace_medicare_person_submits', 'ssn_collected' => false, 'assigned_resource_officer' => RESOURCE_OFFICER]);
if ($snapHelp) $appendAction('snap_help_request', $receipt, ['channel' => 'official_ohio_portal_person_submits', 'ssn_collected' => false]);
flock($lockFh, LOCK_UN);
fclose($lockFh);

$myLines = david_lines_for($record, array_merge($records, [$record]));
$linesText = $myLines
    ? "YOU ARE IN LINE FOR WHAT YOU PICKED\n"
        . implode("\n", array_map(fn($l) => '- ' . $l['label'] . ': place ' . $l['position'] . ' in that line', $myLines))
        . "\nEach line is in the order people filed. Being in line does not promise a job, bed, benefit, coverage or voucher.\n\n"
    : "You did not check a specific need, so you are on the officer contact list in filing order. Call or text (614) 569-6740 if you need something now.\n\n";

/* ---------- resources: what they need FIRST, then all of them ---------- */
$needsFirst = array_values(array_filter($categories, fn($c) => in_array($c['key'], $needs, true)));
$urgent = [];
if (in_array('health', $needs, true)) $urgent[] = 'In crisis now? Call or text 988 (Suicide & Crisis Lifeline). Immediate danger: 911.';
if (in_array('housing', $needs, true)) $urgent[] = 'Need shelter tonight? Homeless Hotline (614) 274-7000, 24 hours.';
$urgent[] = 'For food, housing, utilities and local help: dial 2-1-1 or (614) 221-2255.';

function resource_text(array $cats): string {
    $s = '';
    foreach ($cats as $c) {
        $s .= "\n== " . $c['label'] . " ==\n";
        foreach ($c['resources'] as $r) {
            $s .= "\n" . $r['name'] . "\n  Phone: " . $r['phone'] . "\n";
            if ($r['link']) $s .= "  Link: " . $r['link'] . "\n";
            $s .= '  ' . wordwrap($r['access'], 74, "\n  ") . "\n";
            if ($r['note']) $s .= '  Record note: ' . wordwrap($r['note'], 60, "\n  ") . "\n";
        }
    }
    return $s;
}
$gaps = "Honest gaps: no walk-in reentry housing was verified, and no open adult reentry-mentor program was confirmed. Hours, waitlists and eligibility change - call before going. A referral is not a confirmed bed, job, voucher or benefit, and nobody is promised a job. General information, not legal advice.";

function send_mail(string $to, string $subject, string $body, string $cc = '', string $replyTo = ''): bool {
    if (getenv('DAVID_SIGNUP_DISABLE_MAIL') === '1') return false;
    $headers = ['From: F.E.L.O.N.S. Union <' . FROM_ADDR . '>',
        'Content-Type: text/plain; charset=UTF-8', 'Content-Transfer-Encoding: 8bit'];
    if ($cc !== '') $headers[] = 'Cc: ' . $cc;
    if ($replyTo !== '') $headers[] = 'Reply-To: ' . $replyTo;
    return @mail($to, $subject, $body, implode("\r\n", $headers));
}

$showWarming = $urgentCold || in_array('housing', $needs, true);
$showSnap = $snapHelp || in_array('social', $needs, true);
$showInsurance = $insuranceHelp || in_array('health', $needs, true);
$warmingText = '';
if ($showWarming) {
    $warmingText = "\nGET WARM NOW - no bed is guaranteed; call the Homeless Hotline 614.274.7000 first.\n";
    foreach ($actionData['warming'] as $w) $warmingText .= "\n{$w['name']}\n  {$w['phone']}\n  {$w['detail']}\n";
    $warmingText .= 'Current list: ' . $actionData['warming_source'] . "\n";
}
$snapText = '';
if ($showSnap) {
    $snapText = "\n" . $actionData['snap']['title'] . "\n";
    foreach ($actionData['snap']['steps'] as $i => $step) $snapText .= ($i + 1) . '. ' . $step . "\n";
    $snapText .= 'Official application: ' . $actionData['snap']['official_url'] . "\nPhone: " . $actionData['snap']['phone'] . "\n";
}

$insuranceText = '';
if ($showInsurance) {
    $insuranceText = "\n" . $actionData['insurance']['title'] . "\n" . $actionData['insurance']['warning'] . "\n";
    foreach ($actionData['insurance']['channels'] as $ch) {
        $insuranceText .= "\n{$ch['name']}\n  {$ch['phone']}\n  {$ch['link']}\n  {$ch['detail']}\n";
    }
}

/* Immediate welcome to the person, if they gave an email. */
$welcomeAttempted = false;
$welcomeAccepted = false;
if ($email !== '') {
    $welcomeAttempted = true;
    $body = "Welcome to the F.E.L.O.N.S. Union, $name.\n\n"
        . "You are on the record. Your sign-up number is $receipt.\n"
        . "Not accepting dues right now. No payment is taken.\n"
        . "A union officer will contact you. Need us sooner? Call or text (614) 569-6740.\n\n" . $linesText
        . implode("\n", $urgent) . "\n" . $warmingText . $snapText . $insuranceText . "\n"
        . ($needsFirst ? "WHAT YOU ASKED FOR - FIRST\n" . resource_text($needsFirst) . "\n\n" : '')
        . "ALL RESOURCES (Columbus / Franklin County, checked 2026-12-11)\n"
        . resource_text($categories) . "\n\n" . $gaps . "\n";
    $welcomeAccepted = send_mail($email, "You are on the record - $receipt - F.E.L.O.N.S. Union resources", $body);
}

/* Officers, immediately. Phone-only is flagged: no texting service exists. */
$needLabels = $needsFirst ? implode(', ', array_column($needsFirst, 'label')) : '(none checked)';
$officerBody = ($urgentCold ? "URGENT - COLD / NEEDS SHELTER TONIGHT. Contact them now. They were given the Homeless Hotline 614.274.7000 and the warming list. No bed is guaranteed.\n\n" : '')
    . ($snapHelp ? "SNAP HELP ASKED. They were given the official Ohio application to submit themselves. Do not ask for their SSN or password.\n\n" : '')
    . ($insuranceHelp ? "INSURANCE / MEDICAID HELP ASKED. They were given the official Medicaid, Marketplace and Medicare channels to apply themselves. Do not ask for their SSN, password or member ID.\n\n" : '')
    . "Resource officer assigned: " . RESOURCE_OFFICER . ". Queue place (filing order): " . $seq . " (" . $receipt . "). Urgent is flagged, order is preserved.\n\n"
    . ($email === ''
        ? "PHONE ONLY - CONTACT IMMEDIATELY. David cannot text or call; no SMS service is set up. An officer must call or text this person now.\n\n"
        : "New sign-up. David emailed them their receipt and resources immediately; an officer should still contact them.\n\n")
    . "Receipt: $receipt\nName: $name\nPhone: $phone\nEmail: " . ($email ?: '(none given)')
    . "\nCity: " . ($city ?: '(not given)') . "\nWants to: $interest\nBest way: $reach"
    . "\nNeeds: $needLabels\n" . $linesText . "Note: " . ($note ?: '(none)')
    . "\nConsent to contact: yes\nRecorded (UTC): " . $record['at_utc']
    . "\nLedger hash: " . $record['hash'] . "\n";
$officerAccepted = send_mail(OFFICER_TO,
    ($urgentCold ? 'URGENT SHELTER - ' : ($email === '' ? 'IMMEDIATE FOLLOW-UP (phone only) - ' : 'New sign-up - ')) . $receipt . ' - ' . $interest,
    $officerBody, OFFICER_CC, $email);

if ((!$officerAccepted || ($welcomeAttempted && !$welcomeAccepted)) && getenv('DAVID_SIGNUP_DISABLE_MAIL') !== '1') {
    // The ledger is the record; a failed email is logged privately, never hidden.
    @file_put_contents($dataDir . '/mail-failures.jsonl', canonical([
        'at_utc' => gmdate('Y-m-d\TH:i:s\Z'), 'receipt' => $receipt,
        'officer_mail_accepted' => $officerAccepted, 'welcome_mail_accepted' => $welcomeAccepted,
    ]) . "\n", FILE_APPEND);
    @chmod($dataDir . '/mail-failures.jsonl', 0600);
}

out(201, [
    'ok' => true,
    'receipt' => $receipt,
    'count' => $seq,
    'urgent' => $urgent,
    'needs_first' => $needsFirst,
    'all_resources' => $categories,
    'gaps' => $gaps,
    'action_token' => $actionToken,
    'warming' => $showWarming ? $actionData['warming'] : [],
    'warming_source' => $actionData['warming_source'],
    'snap' => $showSnap ? $actionData['snap'] : null,
    'insurance' => $showInsurance ? $actionData['insurance'] : null,
    'assigned_resource_officer' => RESOURCE_OFFICER,
    'lines' => $myLines,
    'welcome_email' => $email === '' ? 'phone_only' : ($welcomeAccepted ? 'sent' : 'attempted'),
]);
