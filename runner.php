<?php
/**
 * runner.php — CLI DNS check runner.
 *
 * Run via cron on whatever interval suits your migration monitoring needs:
 *   * /15 * * * * /usr/bin/php /path/to/dns_migration_monitor/runner.php
 *
 * Results are written atomically to:
 *   data/status.json   — full per-domain check results
 *   data/last_run.json — lightweight timestamp + summary
 *
 * Usage:
 *   php runner.php [--domain=example.com]   (limit to one domain for testing)
 *   php runner.php --verbose                (print progress to stdout)
 *
 * Copyright (c) 2026 Brad Boegler <bradthx@gmail.com>. GNU GPLv3.
 */

declare(strict_types=1);

// Ensure we run from the project root regardless of cwd
chdir(__DIR__);

require_once __DIR__ . '/lib/RecordParser.php';
require_once __DIR__ . '/lib/ServerParser.php';
require_once __DIR__ . '/lib/DnsChecker.php';

$appConfig = require __DIR__ . '/config.php';
$ignoreSpfRecords = (bool) ($appConfig['ignore_spf_records'] ?? true);
$enableAxfrCheck = (bool) ($appConfig['enable_axfr_check'] ?? false);
$allowSrvAppendedZoneCorrection = (bool) ($appConfig['allow_srv_appended_zone_correction'] ?? true);
$allowCnameAppendedZoneCorrection = (bool) ($appConfig['allow_cname_appended_zone_correction'] ?? true);
$allowMxAppendedZoneCorrection = (bool) ($appConfig['allow_mx_appended_zone_correction'] ?? true);

// -------------------------------------------------------------------------
// CLI argument parsing
// -------------------------------------------------------------------------

$opts         = getopt('', ['domain:', 'verbose']);
$filterDomain = $opts['domain'] ?? null;
$verbose      = isset($opts['verbose']);

function log_msg(string $msg, bool $verbose): void
{
    if ($verbose) {
        echo '[' . date('H:i:s') . '] ' . $msg . PHP_EOL;
    }
}

// -------------------------------------------------------------------------
// Load source files
// -------------------------------------------------------------------------

$recordsFile  = __DIR__ . '/records.txt';
$provider1File    = __DIR__ . '/dns_provider1_servers.txt';
$provider2File = __DIR__ . '/dns_provider2_servers.txt';

try {
    $allRecords      = RecordParser::parseFile($recordsFile);
    $provider1Servers    = ServerParser::parseServers($provider1File);
    $provider2Servers = ServerParser::parseServers($provider2File);
} catch (RuntimeException $e) {
    fwrite(STDERR, 'ERROR: ' . $e->getMessage() . PHP_EOL);
    exit(1);
}

if ($ignoreSpfRecords) {
    foreach ($allRecords as $domain => $records) {
        $filtered = array_values(array_filter(
            $records,
            static fn(array $rec): bool => strtoupper((string) ($rec['type'] ?? '')) !== 'SPF'
        ));

        if (count($filtered) === 0) {
            unset($allRecords[$domain]);
            continue;
        }

        $allRecords[$domain] = $filtered;
    }
}

// Representative servers for per-record checks (one per provider)
$provider1Rep = $provider1Servers[0]['hostname']    ?? '';
$provider2Rep  = $provider2Servers[0]['hostname'] ?? '';

// All server hostnames for SOA consistency checks
$provider1All = array_column($provider1Servers,    'hostname');
$provider2All  = array_column($provider2Servers, 'hostname');

if ($provider1Rep === '' || $provider2Rep === '') {
    fwrite(STDERR, 'ERROR: No representative servers found in server files.' . PHP_EOL);
    exit(1);
}

log_msg("DNS Provider 1 representative: {$provider1Rep}", $verbose);
log_msg("DNS Provider 2 representative: {$provider2Rep}", $verbose);
log_msg('Domains to check: ' . count($allRecords), $verbose);

// -------------------------------------------------------------------------
// Run checks per domain
// -------------------------------------------------------------------------

$domainResults = [];
$issueLines    = [];
$issueCsvRows  = [
    ['Domain', 'Name', 'Type', 'DNS Provider 1 Answer', 'DNS Provider 2 Answer'],
];
$runStart      = time();

foreach ($allRecords as $domain => $records) {
    if ($filterDomain !== null && $domain !== $filterDomain) {
        continue;
    }

    log_msg("Checking: {$domain}", $verbose);

    $domainResult = [
        'domain'       => $domain,
        'record_count' => count($records),
        'checked_at'   => date('c'),
        'alerts'       => [],
        'records'      => [],
        'reachability' => [],
        'soa'          => [],
        'dnssec'       => [],
        'tcp'          => [],
        'edns'         => [],
        'delegation'   => [],
        'public_dns'   => [],
        'axfr'         => [],
        'lame'         => [],
    ];

    // 1. Reachability check (parallel)
    $reachCmds = [];
    foreach (['provider1' => $provider1Rep, 'provider2' => $provider2Rep] as $label => $server) {
        $reachCmds[$label] = sprintf(
            'dig @%s %s SOA +norec +time=2 +tries=1 +noall +answer +comments +stats 2>&1',
            escapeshellarg($server),
            escapeshellarg($domain)
        );
    }
    $reachOutputs = DnsChecker::runParallel($reachCmds);

    foreach (['provider1' => $provider1Rep, 'provider2' => $provider2Rep] as $label => $server) {
        $parsed = DnsChecker::parseDigOutput($reachOutputs[$label] ?? '');
        $domainResult['reachability'][$label] = [
            'server'     => $server,
            'reachable'  => $parsed['status'] === 'NOERROR',
            'status'     => $parsed['status'],
            'latency_ms' => $parsed['query_time_ms'],
            'aa'         => $parsed['flags']['aa'],
        ];
    }

    // 2. Per-record checks (parallel batch)
    $recordCmds = [];
    foreach ($records as $idx => $rec) {
        $recordCmds["provider1_{$idx}"] = sprintf(
            'dig @%s %s %s +norec +time=2 +tries=1 +noall +answer +comments +stats 2>&1',
            escapeshellarg($provider1Rep),
            escapeshellarg($rec['fqdn']),
            escapeshellarg($rec['type'])
        );
        $recordCmds["provider2_{$idx}"] = sprintf(
            'dig @%s %s %s +norec +time=2 +tries=1 +noall +answer +comments +stats 2>&1',
            escapeshellarg($provider2Rep),
            escapeshellarg($rec['fqdn']),
            escapeshellarg($rec['type'])
        );
    }

    $recordOutputs = DnsChecker::runParallel($recordCmds);

    foreach ($records as $idx => $rec) {
        $provider1Parsed = DnsChecker::parseDigOutput($recordOutputs["provider1_{$idx}"] ?? '');
        $provider2Parsed  = DnsChecker::parseDigOutput($recordOutputs["provider2_{$idx}"] ?? '');

        $provider1Result = [
            'status'     => $provider1Parsed['status'],
            'answers'    => $provider1Parsed['answers'],
            'ttl'        => $provider1Parsed['ttl'],
            'latency_ms' => $provider1Parsed['query_time_ms'],
            'aa'         => $provider1Parsed['flags']['aa'],
            'tc'         => $provider1Parsed['flags']['tc'],
        ];

        $provider2Result = [
            'status'     => $provider2Parsed['status'],
            'answers'    => $provider2Parsed['answers'],
            'ttl'        => $provider2Parsed['ttl'],
            'latency_ms' => $provider2Parsed['query_time_ms'],
            'aa'         => $provider2Parsed['flags']['aa'],
            'tc'         => $provider2Parsed['flags']['tc'],
        ];

        $matchOptions = [
            'zone' => $domain,
            'allow_mx_appended_zone_correction' => $allowMxAppendedZoneCorrection,
            'allow_srv_appended_zone_correction' => $allowSrvAppendedZoneCorrection,
            'allow_cname_appended_zone_correction' => $allowCnameAppendedZoneCorrection,
        ];

        $match  = ($provider1Result['status'] === 'NOERROR'
                && $provider2Result['status']  === 'NOERROR'
            && DnsChecker::answersMatch($rec['type'], $provider1Result['answers'], $provider2Result['answers'], $matchOptions));

        $alerts = DnsChecker::buildRecordAlerts($provider1Result, $provider2Result, $rec['type'], $matchOptions);

        if (!$match) {
            $issueLines[] = RecordParser::formatRecordLine($rec);
            $issueCsvRows[] = [
                (string) $domain,
                (string) ($rec['name'] ?? ''),
                (string) ($rec['type'] ?? ''),
                implode(' | ', $provider1Result['answers'] ?? []),
                implode(' | ', $provider2Result['answers'] ?? []),
            ];
        }

        $domainResult['records'][] = [
            'fqdn'        => $rec['fqdn'],
            'name'        => $rec['name'],
            'type'        => $rec['type'],
            'expected_ttl' => $rec['ttl'],
            'expected_value' => $rec['value'],
            'provider1'       => $provider1Result,
            'provider2'        => $provider2Result,
            'match'       => $match,
            'alerts'      => $alerts,
        ];

        $domainResult['alerts'] = array_merge($domainResult['alerts'], $alerts);
    }

    // 3. SOA consistency — checked separately per provider so cross-provider
    //    serial differences (expected during migration) don't generate alerts.
    log_msg("  SOA consistency check: {$domain}", $verbose);
    $domainResult['soa'] = [
        'provider1' => DnsChecker::checkSoaAllServers($provider1All, $domain),
        'provider2'  => DnsChecker::checkSoaAllServers($provider2All,  $domain),
    ];

    if (!$domainResult['soa']['provider1']['consistent']) {
        $domainResult['alerts'][] = 'SOA serial inconsistency across DNS Provider 1 nameservers';
    }
    if (!$domainResult['soa']['provider2']['consistent']) {
        $domainResult['alerts'][] = 'SOA serial inconsistency across DNS Provider 2 nameservers';
    }

    // 4. DNSSEC check on DNS Provider 2 representative
    log_msg("  DNSSEC check: {$domain}", $verbose);
    $domainResult['dnssec'] = DnsChecker::checkDnssec($provider2Rep, $domain);

    // 5. TCP fallback — test first A or SOA record
    log_msg("  TCP fallback check: {$domain}", $verbose);
    $tcpCmds = [
        'provider1' => sprintf('dig @%s %s SOA +norec +tcp +time=2 +tries=1 +noall +answer +comments +stats 2>&1', escapeshellarg($provider1Rep), escapeshellarg($domain)),
        'provider2'  => sprintf('dig @%s %s SOA +norec +tcp +time=2 +tries=1 +noall +answer +comments +stats 2>&1', escapeshellarg($provider2Rep), escapeshellarg($domain)),
    ];
    $tcpOutputs = DnsChecker::runParallel($tcpCmds);

    foreach (['provider1' => $provider1Rep, 'provider2' => $provider2Rep] as $label => $server) {
        $parsed = DnsChecker::parseDigOutput($tcpOutputs[$label] ?? '');
        $domainResult['tcp'][$label] = [
            'server'     => $server,
            'success'    => $parsed['status'] === 'NOERROR',
            'status'     => $parsed['status'],
            'latency_ms' => $parsed['query_time_ms'],
        ];
    }

    // 6. EDNS behavior on both providers
    log_msg("  EDNS check: {$domain}", $verbose);
    $domainResult['edns'] = [
        'provider1' => DnsChecker::checkEdns($provider1Rep, $domain),
        'provider2'  => DnsChecker::checkEdns($provider2Rep, $domain),
    ];

    // 7. Delegation trace
    log_msg("  Delegation trace: {$domain}", $verbose);
    $domainResult['delegation'] = DnsChecker::checkDelegation($domain);

    // 8. Public resolver check — use the first A record if one exists, else SOA
    log_msg("  Public resolvers: {$domain}", $verbose);
    $primaryFqdn = $domain;
    $primaryType = 'SOA';

    foreach ($records as $rec) {
        if ($rec['type'] === 'A' && $rec['name'] === '') {
            $primaryFqdn = $rec['fqdn'];
            $primaryType = 'A';
            break;
        }
    }

    $domainResult['public_dns'] = DnsChecker::checkPublicResolvers($primaryFqdn, $primaryType);

    // 9. Zone transfer attempt on both providers
    if ($enableAxfrCheck) {
        log_msg("  AXFR check: {$domain}", $verbose);
        $domainResult['axfr'] = [
            'enabled' => true,
            'provider1' => DnsChecker::checkZoneTransfer($provider1Rep, $domain),
            'provider2'  => DnsChecker::checkZoneTransfer($provider2Rep, $domain),
        ];

        // Alert if AXFR is unexpectedly allowed
        if ($domainResult['axfr']['provider1']['allowed']) {
            $domainResult['alerts'][] = 'DNS Provider 1: zone transfer (AXFR) is allowed — should be blocked';
        }
        if ($domainResult['axfr']['provider2']['allowed']) {
            $domainResult['alerts'][] = 'DNS Provider 2: zone transfer (AXFR) is allowed — should be blocked';
        }
    } else {
        $domainResult['axfr'] = [
            'enabled' => false,
            'notes' => 'AXFR check disabled by config',
        ];
    }

    // 10. Lame delegation check
    log_msg("  Lame delegation: {$domain}", $verbose);
    $domainResult['lame'] = DnsChecker::checkLameDelegation($domain);

    if ($domainResult['lame']['lame']) {
        $domainResult['alerts'][] = 'Possible lame delegation detected';
    }

    // Deduplicate and store domain result
    $domainResult['alerts'] = array_values(array_unique($domainResult['alerts']));
    $domainResults[$domain] = $domainResult;
}

// -------------------------------------------------------------------------
// Build summary statistics
// -------------------------------------------------------------------------

$totalDomains   = count($domainResults);
$matchedDomains = 0;
$errorDomains   = 0;
$totalAlerts    = 0;
$provider1Latencies = [];
$provider2Latencies  = [];

foreach ($domainResults as $dr) {
    $hasError   = false;
    $allMatched = true;

    foreach ($dr['records'] as $rec) {
        if (!$rec['match']) {
            $allMatched = false;
        }
        if (in_array($rec['provider1']['status'], ['SERVFAIL', 'REFUSED', ''], true)
            || in_array($rec['provider2']['status'], ['SERVFAIL', 'REFUSED', ''], true)) {
            $hasError = true;
        }
        if ($rec['provider1']['latency_ms'] > 0) {
            $provider1Latencies[] = $rec['provider1']['latency_ms'];
        }
        if ($rec['provider2']['latency_ms'] > 0) {
            $provider2Latencies[] = $rec['provider2']['latency_ms'];
        }
    }

    if ($allMatched && !$hasError) {
        $matchedDomains++;
    }
    if ($hasError) {
        $errorDomains++;
    }

    $totalAlerts += count($dr['alerts']);
}

$avgProvider1Latency = count($provider1Latencies) > 0
    ? (int) round(array_sum($provider1Latencies) / count($provider1Latencies))
    : 0;

$avgProvider2Latency = count($provider2Latencies) > 0
    ? (int) round(array_sum($provider2Latencies) / count($provider2Latencies))
    : 0;

$summary = [
    'total_domains'       => $totalDomains,
    'matched_domains'     => $matchedDomains,
    'mismatched_domains'  => $totalDomains - $matchedDomains - $errorDomains,
    'error_domains'       => $errorDomains,
    'total_alerts'        => $totalAlerts,
    'avg_provider1_latency'   => $avgProvider1Latency,
    'avg_provider2_latency'    => $avgProvider2Latency,
    'provider1_rep'           => $provider1Rep,
    'provider2_rep'            => $provider2Rep,
];

$statusPayload = [
    'generated_at' => date('c'),
    'run_duration' => time() - $runStart,
    'summary'      => $summary,
    'servers'      => [
        'provider1' => $provider1Servers,
        'provider2'  => $provider2Servers,
    ],
    'domains'      => $domainResults,
];

$lastRunPayload = [
    'generated_at'       => date('c'),
    'run_duration'       => time() - $runStart,
    'total_domains'      => $totalDomains,
    'total_alerts'       => $totalAlerts,
    'matched_domains'    => $matchedDomains,
    'avg_provider1_latency'  => $avgProvider1Latency,
    'avg_provider2_latency'   => $avgProvider2Latency,
];

// -------------------------------------------------------------------------
// Atomic write (temp file + rename)
// -------------------------------------------------------------------------

$dataDir = __DIR__ . '/data';

function writeJsonAtomic(string $dataDir, string $filename, array $payload): void
{
    $targetPath = "{$dataDir}/{$filename}";
    $tmpPath    = "{$dataDir}/.{$filename}.tmp";

    $json = json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

    if ($json === false) {
        throw new RuntimeException("JSON encode failed for {$filename}");
    }

    if (file_put_contents($tmpPath, $json, LOCK_EX) === false) {
        throw new RuntimeException("Failed to write temp file: {$tmpPath}");
    }

    if (!rename($tmpPath, $targetPath)) {
        throw new RuntimeException("Failed to rename {$tmpPath} to {$targetPath}");
    }
}

function writeTextAtomic(string $dataDir, string $filename, string $content): void
{
    $targetPath = "{$dataDir}/{$filename}";
    $tmpPath    = "{$dataDir}/.{$filename}.tmp";

    if (file_put_contents($tmpPath, $content, LOCK_EX) === false) {
        throw new RuntimeException("Failed to write temp file: {$tmpPath}");
    }

    if (!rename($tmpPath, $targetPath)) {
        throw new RuntimeException("Failed to rename {$tmpPath} to {$targetPath}");
    }
}

function buildCsvContent(array $rows): string
{
    $stream = fopen('php://temp', 'r+');
    if ($stream === false) {
        throw new RuntimeException('Failed to open temporary stream for CSV output');
    }

    foreach ($rows as $row) {
        if (fputcsv($stream, $row) === false) {
            fclose($stream);
            throw new RuntimeException('Failed to write CSV row');
        }
    }

    rewind($stream);
    $csv = stream_get_contents($stream);
    fclose($stream);

    if ($csv === false) {
        throw new RuntimeException('Failed to read CSV content from temporary stream');
    }

    return $csv;
}

try {
    writeJsonAtomic($dataDir, 'status.json', $statusPayload);
    writeJsonAtomic($dataDir, 'last_run.json', $lastRunPayload);
    $issuesText = implode(PHP_EOL, $issueLines);
    if ($issuesText !== '') {
        $issuesText .= PHP_EOL;
    }
    writeTextAtomic($dataDir, 'issues.txt', $issuesText);

    $runStamp = date('Ymd_His');
    $issuesCsvFilename = 'issues_records_' . $runStamp . '.csv';
    $issuesCsvContent = buildCsvContent($issueCsvRows);
    writeTextAtomic($dataDir, $issuesCsvFilename, $issuesCsvContent);

    log_msg('Wrote data/status.json, data/last_run.json, data/issues.txt, and data/' . $issuesCsvFilename, $verbose);
} catch (RuntimeException $e) {
    fwrite(STDERR, 'ERROR: ' . $e->getMessage() . PHP_EOL);
    exit(1);
} finally {
    // Remove the lock file so the API knows the runner is no longer active.
    // Fall back to truncation if unlink fails due to cross-owner permissions
    // (e.g. lock written by apache, removed by brad or vice versa).
    $lockFile = $dataDir . '/.runner.lock';
    if (file_exists($lockFile)) {
        if (!@unlink($lockFile)) {
            file_put_contents($lockFile, '');
        }
    }
}

log_msg('Run complete. Duration: ' . (time() - $runStart) . 's', $verbose);
