<?php
/**
 * tests/test_dns.php — Integration tests for DnsChecker.
 *
 * These tests make real DNS queries against known-good public infrastructure
 * (google.com on 8.8.8.8). Requires network access.
 *
 * Run: php tests/test_dns.php
 *
 * Exits with code 0 on all pass, 1 on any failure.
 *
 * Copyright (c) 2026 Brad Boegler <bradthx@gmail.com>. GNU GPLv3.
 */

declare(strict_types=1);

chdir(__DIR__ . '/..');

require_once __DIR__ . '/../lib/DnsChecker.php';

$passed = 0;
$failed = 0;

function assert_true(bool $condition, string $label): void
{
    global $passed, $failed;
    if ($condition) {
        echo "  PASS  {$label}\n";
        $passed++;
    } else {
        echo "  FAIL  {$label}\n";
        $failed++;
    }
}

function assert_equal(mixed $actual, mixed $expected, string $label): void
{
    assert_true($actual === $expected, "{$label} (expected " . json_encode($expected) . ", got " . json_encode($actual) . ")");
}

// -------------------------------------------------------------------------
// parseDigOutput tests — use a static dig output string, no network needed
// -------------------------------------------------------------------------

echo "\n=== parseDigOutput tests (offline) ===\n\n";

$sampleDig = <<<'DIG'

; <<>> DiG 9.18.0 <<>> @8.8.8.8 google.com A +time=2 +tries=1 +noall +answer +comments +stats
; (1 server found)
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 12345
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1

;; ANSWER SECTION:
google.com.		300	IN	A	142.250.80.46

;; Query time: 17 msec
;; SERVER: 8.8.8.8#53(8.8.8.8) (UDP)
;; WHEN: Sun Jun 01 12:00:00 UTC 2026
;; MSG SIZE  rcvd: 55

DIG;

$parsed = DnsChecker::parseDigOutput($sampleDig);

assert_equal($parsed['status'],        'NOERROR', 'parseDigOutput: status NOERROR');
assert_equal($parsed['query_time_ms'], 17,         'parseDigOutput: query time 17ms');
assert_equal($parsed['server'],        '8.8.8.8',  'parseDigOutput: server 8.8.8.8');
assert_equal($parsed['ttl'],           300,         'parseDigOutput: TTL 300');
assert_true(count($parsed['answers']) === 1,        'parseDigOutput: one answer');
assert_equal($parsed['answers'][0],    '142.250.80.46', 'parseDigOutput: correct answer value');
assert_true($parsed['flags']['qr'],                 'parseDigOutput: qr flag set');
assert_true($parsed['flags']['rd'],                 'parseDigOutput: rd flag set');
assert_true(!$parsed['flags']['aa'],                'parseDigOutput: aa flag not set (recursive resolver)');

// SOA output
$soaDig = <<<'DIG'
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 99
;; flags: qr aa rd; QUERY: 1, ANSWER: 1
;; ANSWER SECTION:
example.com.	3600	IN	SOA	ns1.example.com. admin.example.com. 2024060101 3600 900 604800 300
;; Query time: 42 msec
;; SERVER: 198.181.116.14#53(198.181.116.14)
DIG;

$soaParsed = DnsChecker::parseDigOutput($soaDig);
assert_equal($soaParsed['status'], 'NOERROR', 'parseDigOutput SOA: status');
assert_true($soaParsed['flags']['aa'],             'parseDigOutput SOA: aa flag set');
assert_equal($soaParsed['ttl'], 3600,              'parseDigOutput SOA: TTL 3600');
assert_true(count($soaParsed['answers']) === 1,    'parseDigOutput SOA: one answer');

// SERVFAIL
$failDig = <<<'DIG'
;; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 1
;; flags: qr rd ra; QUERY: 1, ANSWER: 0
;; Query time: 5 msec
;; SERVER: 8.8.8.8#53(8.8.8.8)
DIG;

$failParsed = DnsChecker::parseDigOutput($failDig);
assert_equal($failParsed['status'], 'SERVFAIL', 'parseDigOutput: SERVFAIL status');
assert_equal(count($failParsed['answers']), 0,   'parseDigOutput SERVFAIL: empty answers');

// Empty output (timeout)
$emptyParsed = DnsChecker::parseDigOutput('');
assert_equal($emptyParsed['status'], '',      'parseDigOutput empty: empty status');
assert_equal($emptyParsed['query_time_ms'], -1, 'parseDigOutput empty: latency -1');

// TXT chunking offset differences should compare as equal
$txtA = [
    '"v=DKIM1; k=rsa; p=ABCDEF0123456789" "XYZ9876543210;"',
];
$txtB = [
    '"v=DKIM1; k=rsa; p=ABCDEF0123456789X" "YZ9876543210;"',
];
assert_true(
    DnsChecker::answersMatch('TXT', $txtA, $txtB),
    'answersMatch TXT: joins split quoted chunks into same canonical string'
);

// Same content but with one side in a single quoted chunk
$txtSingle = [
    '"v=spf1 include:_spf.example.com ~all"',
];
$txtSplit = [
    '"v=spf1 include:_spf.ex" "ample.com ~all"',
];
assert_true(
    DnsChecker::answersMatch('TXT', $txtSingle, $txtSplit),
    'answersMatch TXT: single and split chunk forms compare equal'
);

// Mismatch still detected when payload really differs
$txtDifferent = [
    '"v=spf1 include:_spf.example.net ~all"',
];
assert_true(
    !DnsChecker::answersMatch('TXT', $txtSingle, $txtDifferent),
    'answersMatch TXT: real value difference remains mismatch'
);

$srvProvider1Wrong = [
    '100 1 5061 sipfed.online.lync.com.classiccarpetcleaning.ie.',
];
$srvProvider2Correct = [
    '100 1 5061 sipfed.online.lync.com.',
];
assert_true(
    DnsChecker::answersMatch('SRV', $srvProvider1Wrong, $srvProvider2Correct, [
        'zone' => 'classiccarpetcleaning.ie',
        'allow_srv_appended_zone_correction' => true,
    ]),
    'answersMatch SRV: appended zone correction compares equal when enabled'
);

assert_true(
    !DnsChecker::answersMatch('SRV', $srvProvider1Wrong, $srvProvider2Correct, [
        'zone' => 'classiccarpetcleaning.ie',
        'allow_srv_appended_zone_correction' => false,
    ]),
    'answersMatch SRV: appended zone correction stays strict when disabled'
);

$srvAlerts = DnsChecker::buildRecordAlerts(
    ['status' => 'NOERROR', 'answers' => $srvProvider1Wrong, 'aa' => true, 'latency_ms' => 22, 'tc' => false],
    ['status' => 'NOERROR', 'answers' => $srvProvider2Correct, 'aa' => true, 'latency_ms' => 19, 'tc' => false],
    'SRV',
    ['zone' => 'classiccarpetcleaning.ie', 'allow_srv_appended_zone_correction' => true]
);
assert_equal(count($srvAlerts), 0, 'buildRecordAlerts SRV: no mismatch alert with appended zone correction enabled');

$cnameProvider1Wrong = [
    'flash.funnels.msgsndr.com.retailleverage.com.',
];
$cnameProvider2Correct = [
    'flash.funnels.msgsndr.com.',
];
assert_true(
    DnsChecker::answersMatch('CNAME', $cnameProvider1Wrong, $cnameProvider2Correct, [
        'zone' => 'retailleverage.com',
        'allow_cname_appended_zone_correction' => true,
    ]),
    'answersMatch CNAME: appended zone correction compares equal when enabled'
);

assert_true(
    !DnsChecker::answersMatch('CNAME', $cnameProvider1Wrong, $cnameProvider2Correct, [
        'zone' => 'retailleverage.com',
        'allow_cname_appended_zone_correction' => false,
    ]),
    'answersMatch CNAME: appended zone correction stays strict when disabled'
);

$mxProvider1Wrong = [
    '10 mailstore1.secureserver.net.malcp.org.',
    '0 smtp.secureserver.net.malcp.org.',
];
$mxProvider2Correct = [
    '0 smtp.secureserver.net.',
    '10 mailstore1.secureserver.net.',
];
assert_true(
    DnsChecker::answersMatch('MX', $mxProvider1Wrong, $mxProvider2Correct, [
        'zone' => 'malcp.org',
        'allow_mx_appended_zone_correction' => true,
    ]),
    'answersMatch MX: appended zone correction compares equal and ignores ordering'
);

assert_true(
    !DnsChecker::answersMatch('MX', $mxProvider1Wrong, $mxProvider2Correct, [
        'zone' => 'malcp.org',
        'allow_mx_appended_zone_correction' => false,
    ]),
    'answersMatch MX: appended zone correction stays strict when disabled'
);

// -------------------------------------------------------------------------
// Live DNS tests (require network access)
// -------------------------------------------------------------------------

echo "\n=== DnsChecker live tests (network required) ===\n\n";

// Test basic record query against Google Public DNS
$result = DnsChecker::checkRecord('8.8.8.8', 'google.com', 'A');

assert_equal($result['status'], 'NOERROR', 'checkRecord google.com A: NOERROR');
assert_true(count($result['answers']) > 0, 'checkRecord google.com A: at least one answer');
assert_true($result['latency_ms'] >= 0, 'checkRecord google.com A: latency is non-negative');
assert_true(is_bool($result['aa']), 'checkRecord: aa is boolean');
assert_true(is_bool($result['tc']), 'checkRecord: tc is boolean');

// NXDOMAIN
$nxResult = DnsChecker::checkRecord('8.8.8.8', 'thisdomaindoesnotexist999.example.invalid', 'A');
assert_equal($nxResult['status'], 'NXDOMAIN', 'checkRecord NXDOMAIN: correct status');

// Reachability
$reach = DnsChecker::checkReachability('8.8.8.8', 'google.com');
assert_true($reach['reachable'], 'checkReachability 8.8.8.8 google.com: reachable');
assert_true($reach['latency_ms'] >= 0, 'checkReachability: latency non-negative');

// TCP fallback
$tcp = DnsChecker::checkTcp('8.8.8.8', 'google.com', 'A');
assert_true($tcp['success'], 'checkTcp google.com A: success');
assert_equal($tcp['status'], 'NOERROR', 'checkTcp: NOERROR');

// Public resolvers
$pub = DnsChecker::checkPublicResolvers('google.com', 'A');
assert_true(isset($pub['8.8.8.8']),  'checkPublicResolvers: has 8.8.8.8');
assert_true(isset($pub['1.1.1.1']),  'checkPublicResolvers: has 1.1.1.1');
assert_true(isset($pub['9.9.9.9']),  'checkPublicResolvers: has 9.9.9.9');
assert_equal($pub['8.8.8.8']['status'], 'NOERROR', 'checkPublicResolvers 8.8.8.8: NOERROR');

// runParallel — two simultaneous queries
$cmds = [
    'q1' => 'dig @8.8.8.8 google.com A +time=2 +tries=1 +noall +answer +comments +stats',
    'q2' => 'dig @1.1.1.1 google.com A +time=2 +tries=1 +noall +answer +comments +stats',
];
$parallelOutputs = DnsChecker::runParallel($cmds);
assert_true(isset($parallelOutputs['q1']) && $parallelOutputs['q1'] !== '', 'runParallel: q1 has output');
assert_true(isset($parallelOutputs['q2']) && $parallelOutputs['q2'] !== '', 'runParallel: q2 has output');

// buildRecordAlerts — no alerts when both providers match
$goodProvider1 = ['status' => 'NOERROR', 'answers' => ['1.2.3.4'], 'aa' => true,  'latency_ms' => 50,  'tc' => false];
$goodProvider2  = ['status' => 'NOERROR', 'answers' => ['1.2.3.4'], 'aa' => true,  'latency_ms' => 60,  'tc' => false];
$alerts = DnsChecker::buildRecordAlerts($goodProvider1, $goodProvider2, 3600);
assert_equal(count($alerts), 0, 'buildRecordAlerts: no alerts when matching');

// buildRecordAlerts — mismatch
$mismatchProvider2 = ['status' => 'NOERROR', 'answers' => ['9.8.7.6'], 'aa' => true, 'latency_ms' => 60, 'tc' => false];
$alerts2 = DnsChecker::buildRecordAlerts($goodProvider1, $mismatchProvider2, 3600);
assert_true(count($alerts2) > 0, 'buildRecordAlerts: alert when answers differ');

// buildRecordAlerts — SERVFAIL
$failProvider1 = ['status' => 'SERVFAIL', 'answers' => [], 'aa' => false, 'latency_ms' => 5, 'tc' => false];
$alerts3 = DnsChecker::buildRecordAlerts($failProvider1, $goodProvider2, 3600);
assert_true(in_array('DNS Provider 1: SERVFAIL', $alerts3, true), 'buildRecordAlerts: SERVFAIL alert present');

echo "\n=== Summary ===\n\n";
echo "  Passed: {$passed}\n";
echo "  Failed: {$failed}\n\n";

exit($failed > 0 ? 1 : 0);
