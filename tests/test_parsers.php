<?php
/**
 * tests/test_parsers.php — Unit tests for RecordParser and ServerParser.
 *
 * Run: php tests/test_parsers.php
 *
 * Exits with code 0 on all pass, 1 on any failure.
 *
 * Copyright (c) 2026 Brad Boegler <bradthx@gmail.com>. GNU GPLv3.
 */

declare(strict_types=1);

chdir(__DIR__ . '/..');

require_once __DIR__ . '/../lib/RecordParser.php';
require_once __DIR__ . '/../lib/ServerParser.php';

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

echo "\n=== RecordParser tests ===\n\n";

$recordsFile = __DIR__ . '/../records.txt';

// Parse the real records file
$grouped = RecordParser::parseFile($recordsFile);

// Should have multiple domains
assert_true(count($grouped) > 0, 'parseFile: returns at least one domain');

// Each domain entry should be a non-empty array of records
foreach ($grouped as $domain => $records) {
    assert_true(is_string($domain) && $domain !== '', "Domain key is non-empty string: {$domain}");
    assert_true(is_array($records) && count($records) > 0, "Records for {$domain} is non-empty array");
    break; // just check first domain to avoid noise
}

// All record entries should have required keys
$flat = RecordParser::parseFlat($recordsFile);
assert_true(count($flat) > 0, 'parseFlat: returns records');

$firstRecord = $flat[0];
foreach (['domain', 'name', 'fqdn', 'type', 'ttl', 'value'] as $key) {
    assert_true(array_key_exists($key, $firstRecord), "Record has key: {$key}");
}

// FQDN should be built correctly
// Apex record (name=='') => fqdn == domain
// Sub record  (name=='www') => fqdn == www.domain
foreach ($flat as $rec) {
    if ($rec['name'] === '') {
        assert_equal($rec['fqdn'], $rec['domain'], "Apex FQDN matches domain: {$rec['domain']}");
    } else {
        $expectedFqdn = $rec['name'] . '.' . $rec['domain'];
        assert_equal($rec['fqdn'], $expectedFqdn, "Sub FQDN: {$rec['fqdn']}");
    }
    break; // just test first found of each kind
}

// getDomains returns list of strings
$domains = RecordParser::getDomains($recordsFile);
assert_true(is_array($domains) && count($domains) > 0, 'getDomains: returns array');
assert_true(is_string($domains[0]), 'getDomains: first element is string');

// TTL is numeric
foreach ($flat as $rec) {
    assert_true(is_int($rec['ttl']), "TTL is int for {$rec['fqdn']} ({$rec['type']})");
    break;
}

// Format helper should preserve the input layout
$formatted = RecordParser::formatRecordLine([
    'domain' => 'example.com',
    'name'   => 'www',
    'type'   => 'A',
    'ttl'    => 300,
    'value'  => '203.0.113.10',
]);
assert_equal($formatted, "example.com\twww\tA\t300\t203.0.113.10", 'formatRecordLine: TSV layout');

// Type is uppercase
foreach ($flat as $rec) {
    assert_equal($rec['type'], strtoupper($rec['type']), "Type is uppercase: {$rec['type']}");
    break;
}

// Mixed delimiter support (tabs plus space separated rows)
$tmpMixed = __DIR__ . '/tmp_mixed_records.txt';
$tmpMixedContent = implode("\n", [
    "example.com\twww\tA\t300\t203.0.113.10",
    "example.org mail CNAME 3600 target.example.net.",
    "example.net MX 300 aspmx.l.google.com.",
    "example.edu txt TXT 1800 \"v=spf1 include:_spf.google.com ~all\"",
]) . "\n";
file_put_contents($tmpMixed, $tmpMixedContent);

$mixed = RecordParser::parseFile($tmpMixed);
assert_equal(count($mixed), 4, 'parseFile mixed delimiters: 4 domains parsed');
assert_equal($mixed['example.com'][0]['name'], 'www', 'mixed delimiters: tab row keeps name');
assert_equal($mixed['example.org'][0]['name'], 'mail', 'mixed delimiters: spaced row parses name');
assert_equal($mixed['example.net'][0]['name'], '', 'mixed delimiters: apex spaced row has blank name');
assert_equal($mixed['example.net'][0]['type'], 'MX', 'mixed delimiters: apex spaced row parses type');
assert_equal($mixed['example.net'][0]['value'], 'aspmx.l.google.com.', 'mixed delimiters: apex spaced row parses value');

@unlink($tmpMixed);

echo "\n=== ServerParser tests ===\n\n";

$provider1File = __DIR__ . '/../dns_provider1_servers.txt';
$provider2File = __DIR__ . '/../dns_provider2_servers.txt';

// Both files use the unified parseServers() format
$provider1Servers = ServerParser::parseServers($provider1File);
$provider2Servers = ServerParser::parseServers($provider2File);

// DNS Provider 1 servers
assert_true(count($provider1Servers) > 0, 'parseServers(provider1): returns servers');

$firstProvider1 = $provider1Servers[0];
assert_true(isset($firstProvider1['hostname']), 'DNS Provider 1 entry has hostname key');
assert_true(isset($firstProvider1['ipv4']),     'DNS Provider 1 entry has ipv4 key');
assert_true(isset($firstProvider1['ipv6']),     'DNS Provider 1 entry has ipv6 key');

// Hostname should contain a dot (e.g. ns10.digicertdns.com)
assert_true(str_contains($firstProvider1['hostname'], '.'), "DNS Provider 1 hostname looks like FQDN: {$firstProvider1['hostname']}");

// Provider 1 file may include hostnames only or include explicit IP columns.
if ($firstProvider1['ipv4'] !== '') {
    assert_true((bool) preg_match('/^\d+\.\d+\.\d+\.\d+$/', $firstProvider1['ipv4']), "DNS Provider 1 IPv4 format valid: {$firstProvider1['ipv4']}");
}
if ($firstProvider1['ipv6'] !== '') {
    assert_true(str_contains($firstProvider1['ipv6'], ':'), "DNS Provider 1 IPv6 format valid: {$firstProvider1['ipv6']}");
}

assert_equal(count($provider1Servers), count(ServerParser::getHostnames($provider1File)), 'provider1 hostnames count matches parsed server count');

// getHostnames / getProvider1Hostnames alias
$hostnames = ServerParser::getHostnames($provider1File);
assert_equal(count($hostnames), count($provider1Servers), 'getHostnames(provider1): count matches server count');
assert_true(is_string($hostnames[0]), 'getHostnames: first element is string');

$hostnamesAlias = ServerParser::getProvider1Hostnames($provider1File);
assert_equal($hostnames, $hostnamesAlias, 'getProvider1Hostnames is alias of getHostnames');

// DNS Provider 2 servers (may have only hostnames, no IPs)
assert_true(count($provider2Servers) > 0, 'parseServers(provider2): returns servers');

$firstProvider2 = $provider2Servers[0];
assert_true(isset($firstProvider2['hostname']), 'DNS Provider 2 entry has hostname key');
assert_true(isset($firstProvider2['ipv4']),     'DNS Provider 2 entry has ipv4 key');
assert_true(isset($firstProvider2['ipv6']),     'DNS Provider 2 entry has ipv6 key');

// Hostname must be non-empty
assert_true($firstProvider2['hostname'] !== '', 'DNS Provider 2 first hostname is non-empty');

// getHostnames works for provider2 file too
$provider2Hostnames = ServerParser::getHostnames($provider2File);
assert_equal(count($provider2Hostnames), count($provider2Servers), 'getHostnames(provider2): count matches server count');
assert_true(is_string($provider2Hostnames[0]), 'getHostnames(provider2): first element is string');

echo "\n=== Summary ===\n\n";
echo "  Passed: {$passed}\n";
echo "  Failed: {$failed}\n\n";

exit($failed > 0 ? 1 : 0);
