<?php
/**
 * DnsChecker — all DNS verification logic via shell-exec to dig and delv.
 *
 * All dig calls use +time=2 +tries=1 to keep individual queries fast and
 * prevent a single timeout from blocking the whole check cycle.
 *
 * Parallel execution uses proc_open so multiple dig processes run
 * concurrently. Each public check method returns a structured array that
 * is safe to JSON-encode.
 *
 * Copyright (c) 2026 Brad Boegler <bradthx@gmail.com>. GNU GPLv3.
 */

declare(strict_types=1);

class DnsChecker
{
    /** Latency thresholds in milliseconds */
    private const LATENCY_WARNING  = 200;
    private const LATENCY_CRITICAL = 500;

    /** Default dig timeout and retry settings */
    private const DIG_TIME  = 2;
    private const DIG_TRIES = 1;

    // -------------------------------------------------------------------------
    // Public check methods
    // -------------------------------------------------------------------------

    /**
     * Test whether a nameserver is reachable by querying its SOA for a domain.
     *
     * @param string $server  Hostname or IP of the nameserver.
     * @param string $domain  The zone to query.
     * @return array{reachable:bool, status:string, latency_ms:int, aa:bool, raw:string}
     */
    public static function checkReachability(string $server, string $domain): array
    {
        $cmd = self::buildDigCmd($server, $domain, 'SOA');
        $raw = self::exec($cmd);
        $parsed = self::parseDigOutput($raw);

        return [
            'reachable'  => $parsed['status'] === 'NOERROR',
            'status'     => $parsed['status'],
            'latency_ms' => $parsed['query_time_ms'],
            'aa'         => $parsed['flags']['aa'],
            'raw'        => $raw,
        ];
    }

    /**
     * Query a specific DNS record and return the full answer with metadata.
     *
     * @param string $server  Hostname or IP of the nameserver.
     * @param string $fqdn    Fully qualified name to query (e.g. www.example.com).
     * @param string $type    Record type (A, AAAA, MX, TXT, CNAME, etc.).
     * @return array{status:string, answers:list<string>, ttl:int, latency_ms:int, aa:bool, tc:bool, raw:string}
     */
    public static function checkRecord(string $server, string $fqdn, string $type): array
    {
        $cmd = self::buildDigCmd($server, $fqdn, $type);
        $raw = self::exec($cmd);
        $parsed = self::parseDigOutput($raw);

        return [
            'status'     => $parsed['status'],
            'answers'    => $parsed['answers'],
            'ttl'        => $parsed['ttl'],
            'latency_ms' => $parsed['query_time_ms'],
            'aa'         => $parsed['flags']['aa'],
            'tc'         => $parsed['flags']['tc'],
            'raw'        => $raw,
        ];
    }

    /**
     * Query the SOA record from every listed nameserver and compare serials.
     *
     * @param list<string> $servers  List of hostnames or IPs.
     * @param string       $domain
     * @return array{consistent:bool, serials:array<string,string>, results:array<string,array>}
     */
    public static function checkSoaAllServers(array $servers, string $domain): array
    {
        $commands = [];
        foreach ($servers as $server) {
            $commands[$server] = self::buildDigCmd($server, $domain, 'SOA');
        }

        $outputs = self::runParallel($commands);
        $serials  = [];
        $results  = [];
        $soaFields = null; // Full parsed SOA fields from first server that answers

        foreach ($outputs as $server => $raw) {
            $parsed = self::parseDigOutput($raw);
            // Extract serial from first SOA answer value (field index 6 in SOA RDATA)
            $serial = self::extractSoaSerial($parsed['answers']);
            $serials[$server] = $serial;
            $results[$server] = [
                'status'     => $parsed['status'],
                'serial'     => $serial,
                'latency_ms' => $parsed['query_time_ms'],
                'aa'         => $parsed['flags']['aa'],
            ];

            // Capture full SOA fields from first server that returns an answer
            if ($soaFields === null && !empty($parsed['answers'])) {
                $soaFields = self::parseSoaFields($parsed['answers'][0]);
            }
        }

        $uniqueSerials = array_unique(array_filter(array_values($serials)));
        $consistent    = count($uniqueSerials) <= 1;

        return [
            'consistent' => $consistent,
            'serials'    => $serials,
            'results'    => $results,
            'soa_fields' => $soaFields ?? [],
        ];
    }

    /**
     * Check DNSSEC for a domain: queries DNSKEY and SOA with +dnssec, then
     * runs delv for full chain validation.
     *
     * @param string $server  Nameserver to query.
     * @param string $domain
     * @return array{dnskey_found:bool, rrsig_found:bool, ds_found:bool, delv_valid:bool, delv_output:string, raw_dnskey:string, raw_soa:string}
     */
    public static function checkDnssec(string $server, string $domain): array
    {
        $cmds = [
            'dnskey' => sprintf(
                'dig @%s %s DNSKEY +norec +dnssec +time=%d +tries=%d +noall +answer +comments',
                escapeshellarg($server),
                escapeshellarg($domain),
                self::DIG_TIME,
                self::DIG_TRIES
            ),
            'soa_dnssec' => sprintf(
                'dig @%s %s SOA +norec +dnssec +time=%d +tries=%d +noall +answer +comments',
                escapeshellarg($server),
                escapeshellarg($domain),
                self::DIG_TIME,
                self::DIG_TRIES
            ),
            'ds' => sprintf(
                'dig @%s %s DS +time=%d +tries=%d +noall +answer',
                escapeshellarg($server),
                escapeshellarg($domain),
                self::DIG_TIME,
                self::DIG_TRIES
            ),
            'delv' => sprintf(
                'delv @%s %s SOA 2>&1',
                escapeshellarg($server),
                escapeshellarg($domain)
            ),
        ];

        $outputs = self::runParallel($cmds);

        $dnskeyRaw  = $outputs['dnskey']     ?? '';
        $soaRaw     = $outputs['soa_dnssec'] ?? '';
        $dsRaw      = $outputs['ds']         ?? '';
        $delvOutput = $outputs['delv']        ?? '';

        return [
            'dnskey_found' => (bool) preg_match('/\bDNSKEY\b/', $dnskeyRaw),
            'rrsig_found'  => (bool) preg_match('/\bRRSIG\b/', $soaRaw . $dnskeyRaw),
            'ds_found'     => (bool) preg_match('/\bDS\b/', $dsRaw),
            'delv_valid'   => str_contains($delvOutput, 'fully validated'),
            'delv_output'  => $delvOutput,
            'raw_dnskey'   => $dnskeyRaw,
            'raw_soa'      => $soaRaw,
        ];
    }

    /**
     * Test TCP fallback for a DNS query.
     *
     * @param string $server
     * @param string $fqdn
     * @param string $type
     * @return array{success:bool, status:string, latency_ms:int, answers:list<string>}
     */
    public static function checkTcp(string $server, string $fqdn, string $type): array
    {
        $cmd = sprintf(
            'dig @%s %s %s +norec +tcp +time=%d +tries=%d +noall +answer +comments +stats',
            escapeshellarg($server),
            escapeshellarg($fqdn),
            escapeshellarg($type),
            self::DIG_TIME,
            self::DIG_TRIES
        );

        $raw    = self::exec($cmd);
        $parsed = self::parseDigOutput($raw);

        return [
            'success'    => $parsed['status'] === 'NOERROR',
            'status'     => $parsed['status'],
            'latency_ms' => $parsed['query_time_ms'],
            'answers'    => $parsed['answers'],
        ];
    }

    /**
     * Test EDNS behavior — query with edns=0 and a 1232-byte buffer.
     *
     * @param string $server
     * @param string $domain
     * @return array{edns0_status:string, bufsize_status:string, edns0_latency_ms:int}
     */
    public static function checkEdns(string $server, string $domain): array
    {
        $cmds = [
            'edns0' => sprintf(
                'dig @%s %s SOA +norec +edns=0 +time=%d +tries=%d +noall +comments +stats',
                escapeshellarg($server),
                escapeshellarg($domain),
                self::DIG_TIME,
                self::DIG_TRIES
            ),
            'bufsize' => sprintf(
                'dig @%s %s SOA +norec +bufsize=1232 +time=%d +tries=%d +noall +comments +stats',
                escapeshellarg($server),
                escapeshellarg($domain),
                self::DIG_TIME,
                self::DIG_TRIES
            ),
        ];

        $outputs = self::runParallel($cmds);

        $edns0Parsed   = self::parseDigOutput($outputs['edns0']   ?? '');
        $bufsizeParsed = self::parseDigOutput($outputs['bufsize'] ?? '');

        return [
            'edns0_status'      => $edns0Parsed['status'],
            'bufsize_status'    => $bufsizeParsed['status'],
            'edns0_latency_ms'  => $edns0Parsed['query_time_ms'],
        ];
    }

    /**
     * Perform a delegation trace (dig +trace) to see which NS set is serving
     * the domain from the root downward.
     *
     * @param string $domain
     * @return array{trace:string, ns_list:list<string>}
     */
    public static function checkDelegation(string $domain): array
    {
        // +trace ignores @server and always starts from root
        $cmd = sprintf(
            'dig +trace %s NS +time=%d +tries=%d 2>&1',
            escapeshellarg($domain),
            self::DIG_TIME,
            self::DIG_TRIES
        );

        $raw     = self::exec($cmd);
        $nsList  = [];

        // Collect NS records from the trace output
        if (preg_match_all('/\S+\s+\d+\s+IN\s+NS\s+(\S+)/i', $raw, $matches)) {
            $nsList = array_unique($matches[1]);
        }

        return [
            'trace'   => $raw,
            'ns_list' => array_values($nsList),
        ];
    }

    /**
     * Query three public resolvers (8.8.8.8, 1.1.1.1, 9.9.9.9) for a record.
     *
     * @param string $fqdn
     * @param string $type
     * @return array<string, array{status:string, answers:list<string>, latency_ms:int}>
     */
    public static function checkPublicResolvers(string $fqdn, string $type): array
    {
        $resolvers = ['8.8.8.8' => 'Google', '1.1.1.1' => 'Cloudflare', '9.9.9.9' => 'Quad9'];
        $cmds      = [];

        foreach (array_keys($resolvers) as $ip) {
            // Public resolvers are recursive — do NOT use +norec here
            $cmds[$ip] = sprintf(
                'dig @%s %s %s +time=%d +tries=%d +noall +answer +comments +stats',
                escapeshellarg($ip),
                escapeshellarg($fqdn),
                escapeshellarg($type),
                self::DIG_TIME,
                self::DIG_TRIES
            );
        }

        $outputs = self::runParallel($cmds);
        $result  = [];

        foreach ($outputs as $ip => $raw) {
            $parsed      = self::parseDigOutput($raw);
            $result[$ip] = [
                'label'      => $resolvers[$ip],
                'status'     => $parsed['status'],
                'answers'    => $parsed['answers'],
                'latency_ms' => $parsed['query_time_ms'],
            ];
        }

        return $result;
    }

    /**
     * Attempt a zone transfer (AXFR) — expected to be blocked on both providers.
     *
     * @param string $server
     * @param string $domain
     * @return array{allowed:bool, raw:string}
     */
    public static function checkZoneTransfer(string $server, string $domain): array
    {
        $cmd = sprintf(
            'dig @%s %s AXFR +time=%d +tries=%d 2>&1',
            escapeshellarg($server),
            escapeshellarg($domain),
            self::DIG_TIME,
            self::DIG_TRIES
        );

        $raw = self::exec($cmd);

        // AXFR is allowed if we receive actual resource records back
        $allowed = (bool) preg_match('/\bIN\b.*\bSOA\b/i', $raw)
                && !str_contains($raw, 'Transfer failed')
                && !str_contains($raw, 'REFUSED');

        return ['allowed' => $allowed, 'raw' => $raw];
    }

    /**
     * Detect lame delegation by validating parent delegated NS servers
     * against authoritative SOA responses with AA flag set.
     *
     * @param string $domain
     * @return array{lame:bool, parent_ns:list<string>, auth_ns:list<string>, non_auth_ns:list<string>, notes:string}
     */
    public static function checkLameDelegation(string $domain): array
    {
        $owner = self::normalizeOwnerName($domain);

        // Step 1: resolve the delegated NS set from trace output for this owner.
        $parentCmd = sprintf(
            'dig +trace %s NS +time=%d +tries=%d 2>&1',
            escapeshellarg($domain),
            self::DIG_TIME,
            self::DIG_TRIES
        );

        $parentRaw = self::exec($parentCmd);
        $parentNs = self::extractNsForOwner($parentRaw, $owner);

        if (empty($parentNs)) {
            return [
                'lame'        => false,
                'parent_ns'   => [],
                'auth_ns'     => [],
                'non_auth_ns' => [],
                'notes'       => 'Could not determine delegated NS set from trace output',
            ];
        }

        // Step 2: ask each delegated NS server directly for SOA with +norec.
        $commands = [];
        foreach ($parentNs as $ns) {
            $commands[$ns] = sprintf(
                'dig @%s %s SOA +norec +time=%d +tries=%d +noall +answer +comments +stats 2>&1',
                escapeshellarg($ns),
                escapeshellarg($domain),
                self::DIG_TIME,
                self::DIG_TRIES
            );
        }

        $outputs = self::runParallel($commands);
        $authNs = [];
        $nonAuthNs = [];

        foreach ($parentNs as $ns) {
            $parsed = self::parseDigOutput($outputs[$ns] ?? '');
            $isAuthoritative = $parsed['status'] === 'NOERROR'
                && ($parsed['flags']['aa'] ?? false)
                && !empty($parsed['answers']);

            if ($isAuthoritative) {
                $authNs[] = $ns;
            } else {
                $nonAuthNs[] = $ns;
            }
        }

        $lame = !empty($nonAuthNs);

        return [
            'lame'        => $lame,
            'parent_ns'   => array_values($parentNs),
            'auth_ns'     => array_values($authNs),
            'non_auth_ns' => array_values($nonAuthNs),
            'notes'       => $lame
                ? 'Some delegated NS servers did not return authoritative SOA answers'
                : 'All delegated NS servers returned authoritative SOA answers',
        ];
    }

    /**
     * Normalize owner names to lowercase FQDN format with trailing dot.
     */
    private static function normalizeOwnerName(string $name): string
    {
        return strtolower(rtrim(trim($name), '.')) . '.';
    }

    /**
     * Extract NS targets for a specific owner from dig output.
     *
     * @return list<string>
     */
    private static function extractNsForOwner(string $output, string $owner): array
    {
        $records = [];
        $lines = preg_split('/\R/', $output) ?: [];

        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '' || str_starts_with($line, ';')) {
                continue;
            }

            if (!preg_match('/^(\S+)\s+\d+\s+IN\s+NS\s+(\S+)$/i', $line, $m)) {
                continue;
            }

            $lineOwner = self::normalizeOwnerName($m[1]);
            if ($lineOwner !== $owner) {
                continue;
            }

            $records[] = self::normalizeOwnerName($m[2]);
        }

        $records = array_values(array_unique($records));
        sort($records);

        return $records;
    }

    // -------------------------------------------------------------------------
    // Alert builder
    // -------------------------------------------------------------------------

    /**
     * Compare DNS Provider 1 and DNS Provider 2 results for a single record and return any
     * alert messages. TTL differences between providers are intentionally
     * not flagged — only answer content and response health are checked.
     *
     * @param array $provider1  Output of checkRecord() against DNS Provider 1.
     * @param array $provider2   Output of checkRecord() against DNS Provider 2.
     * @return list<string>
     */
    public static function buildRecordAlerts(array $provider1, array $provider2, mixed $recordType = '', array $options = []): array
    {
        $alerts = [];

        foreach (['DNS Provider 1' => $provider1, 'DNS Provider 2' => $provider2] as $label => $r) {
            if ($r['status'] === 'SERVFAIL') {
                $alerts[] = "{$label}: SERVFAIL";
            } elseif ($r['status'] === 'REFUSED') {
                $alerts[] = "{$label}: REFUSED";
            } elseif ($r['status'] === 'NXDOMAIN') {
                $alerts[] = "{$label}: unexpected NXDOMAIN";
            } elseif ($r['status'] === '') {
                $alerts[] = "{$label}: timeout / no response";
            }

            if (!$r['aa'] && $r['status'] === 'NOERROR') {
                $alerts[] = "{$label}: missing AA (authoritative answer) flag";
            }

            if ($r['latency_ms'] >= self::LATENCY_CRITICAL) {
                $alerts[] = "{$label}: critical latency {$r['latency_ms']}ms";
            } elseif ($r['latency_ms'] >= self::LATENCY_WARNING) {
                $alerts[] = "{$label}: high latency {$r['latency_ms']}ms";
            }
        }

        // Answer drift between old and new provider
        if ($provider1['status'] === 'NOERROR' && $provider2['status'] === 'NOERROR'
            && !self::answersMatch((string) $recordType, $provider1['answers'], $provider2['answers'], $options)) {
            $alerts[] = 'Answer mismatch between DNS Provider 1 and DNS Provider 2';
        }

        return $alerts;
    }

    /**
     * Compare two answer sets for equivalence independent of response order.
     *
     * For MX records, rdata is normalized as "priority hostname" with
     * hostname lowercased and trailing dot removed.
     *
     * @param string       $recordType
     * @param list<string> $left
     * @param list<string> $right
     */
    public static function answersMatch(string $recordType, array $left, array $right, array $options = []): bool
    {
        if (strtoupper($recordType) === 'MX') {
            return self::mxAnswersMatch($left, $right, $options);
        }

        if (strtoupper($recordType) === 'SRV') {
            return self::srvAnswersMatch($left, $right, $options);
        }

        if (strtoupper($recordType) === 'CNAME') {
            return self::cnameAnswersMatch($left, $right, $options);
        }

        return self::normalizeAnswerSet($left, $recordType, $options) === self::normalizeAnswerSet($right, $recordType, $options);
    }

    /**
     * Compare MX answers, optionally treating an appended zone suffix as equivalent.
     *
     * @param list<string> $left
     * @param list<string> $right
     */
    private static function mxAnswersMatch(array $left, array $right, array $options): bool
    {
        $allowAppendedZone = (bool) ($options['allow_mx_appended_zone_correction'] ?? false);
        $zone = strtolower(rtrim((string) ($options['zone'] ?? ''), '.'));

        $leftItems = array_map([self::class, 'parseMxRdata'], $left);
        $rightItems = array_map([self::class, 'parseMxRdata'], $right);

        foreach (array_merge($leftItems, $rightItems) as $item) {
            if ($item === null) {
                return self::normalizeAnswerSet($left, 'MX', $options) === self::normalizeAnswerSet($right, 'MX', $options);
            }
        }

        $used = array_fill(0, count($rightItems), false);

        foreach ($leftItems as $leftItem) {
            $matched = false;
            foreach ($rightItems as $idx => $rightItem) {
                if ($used[$idx]) {
                    continue;
                }

                if (self::mxRecordEquivalent($leftItem, $rightItem, $zone, $allowAppendedZone)) {
                    $used[$idx] = true;
                    $matched = true;
                    break;
                }
            }

            if (!$matched) {
                return false;
            }
        }

        return !in_array(false, $used, true);
    }

    /**
     * Compare CNAME answers, optionally treating an appended zone suffix as equivalent.
     *
     * @param list<string> $left
     * @param list<string> $right
     */
    private static function cnameAnswersMatch(array $left, array $right, array $options): bool
    {
        $allowAppendedZone = (bool) ($options['allow_cname_appended_zone_correction'] ?? false);
        $zone = strtolower(rtrim((string) ($options['zone'] ?? ''), '.'));

        $leftItems = array_map([self::class, 'parseHostnameRdata'], $left);
        $rightItems = array_map([self::class, 'parseHostnameRdata'], $right);

        foreach (array_merge($leftItems, $rightItems) as $item) {
            if ($item === null) {
                return self::normalizeAnswerSet($left, 'CNAME') === self::normalizeAnswerSet($right, 'CNAME');
            }
        }

        $used = array_fill(0, count($rightItems), false);

        foreach ($leftItems as $leftItem) {
            $matched = false;
            foreach ($rightItems as $idx => $rightItem) {
                if ($used[$idx]) {
                    continue;
                }

                if (self::hostEquivalent($leftItem, $rightItem, $zone, $allowAppendedZone)) {
                    $used[$idx] = true;
                    $matched = true;
                    break;
                }
            }

            if (!$matched) {
                return false;
            }
        }

        return !in_array(false, $used, true);
    }

    /**
     * Compare SRV answers, optionally treating an appended zone suffix as equivalent.
     *
     * @param list<string> $left
     * @param list<string> $right
     */
    private static function srvAnswersMatch(array $left, array $right, array $options): bool
    {
        $allowAppendedZone = (bool) ($options['allow_srv_appended_zone_correction'] ?? false);
        $zone = strtolower(rtrim((string) ($options['zone'] ?? ''), '.'));

        $leftItems = array_map([self::class, 'parseSrvRdata'], $left);
        $rightItems = array_map([self::class, 'parseSrvRdata'], $right);

        foreach (array_merge($leftItems, $rightItems) as $item) {
            if ($item === null) {
                return self::normalizeAnswerSet($left, 'SRV') === self::normalizeAnswerSet($right, 'SRV');
            }
        }

        $used = array_fill(0, count($rightItems), false);

        foreach ($leftItems as $leftItem) {
            $matched = false;
            foreach ($rightItems as $idx => $rightItem) {
                if ($used[$idx]) {
                    continue;
                }
                if (self::srvRecordEquivalent($leftItem, $rightItem, $zone, $allowAppendedZone)) {
                    $used[$idx] = true;
                    $matched = true;
                    break;
                }
            }

            if (!$matched) {
                return false;
            }
        }

        return !in_array(false, $used, true);
    }

    /**
     * Normalize and sort an answer set for deterministic comparison.
     *
     * @param list<string> $answers
     * @return list<string>
     */
    private static function normalizeAnswerSet(array $answers, string $recordType, array $options = []): array
    {
        $out = [];
        $isMx = strtoupper($recordType) === 'MX';
        $isTxtLike = in_array(strtoupper($recordType), ['TXT', 'SPF'], true);

        foreach ($answers as $answer) {
            $a = trim(preg_replace('/\s+/', ' ', (string) $answer) ?? (string) $answer);
            if ($isMx) {
                $a = self::normalizeMxRdata($a, $options);
            } elseif ($isTxtLike) {
                $a = self::normalizeTxtRdata($a);
            }
            $out[] = $a;
        }

        sort($out);
        return $out;
    }

    /**
     * Canonicalize MX rdata: "<priority> <target>".
     */
    private static function normalizeMxRdata(string $rdata, array $options = []): string
    {
        $allowAppendedZone = (bool) ($options['allow_mx_appended_zone_correction'] ?? false);
        $zone = strtolower(rtrim((string) ($options['zone'] ?? ''), '.'));

        if (preg_match('/^(\d+)\s+(\S+)$/', trim($rdata), $m)) {
            $prio = $m[1];
            $host = self::normalizeHostForComparison($m[2], $zone, $allowAppendedZone);
            return $prio . ' ' . $host;
        }

        // Fallback for unusual formatting
        return strtolower(rtrim(trim($rdata), '.'));
    }

    /**
     * Parse canonical MX rdata fields.
     *
     * @return array{priority:int,target:string}|null
     */
    private static function parseMxRdata(string $rdata): ?array
    {
        if (!preg_match('/^(\d+)\s+(\S+)$/', trim($rdata), $m)) {
            return null;
        }

        return [
            'priority' => (int) $m[1],
            'target' => strtolower(rtrim($m[2], '.')),
        ];
    }

    /**
     * Parse canonical SRV rdata fields.
     *
     * @return array{priority:int,weight:int,port:int,target:string}|null
     */
    private static function parseSrvRdata(string $rdata): ?array
    {
        if (!preg_match('/^(\d+)\s+(\d+)\s+(\d+)\s+(\S+)$/', trim($rdata), $m)) {
            return null;
        }

        return [
            'priority' => (int) $m[1],
            'weight' => (int) $m[2],
            'port' => (int) $m[3],
            'target' => strtolower(rtrim($m[4], '.')),
        ];
    }

    /**
     * Parse a hostname style rdata value (CNAME target).
     */
    private static function parseHostnameRdata(string $rdata): ?string
    {
        $normalized = strtolower(rtrim(trim($rdata), '.'));
        if ($normalized === '' || preg_match('/\s/', $normalized)) {
            return null;
        }

        return $normalized;
    }

    /**
     * Compare two hostnames with optional appended-zone correction.
     */
    private static function hostEquivalent(string $left, string $right, string $zone, bool $allowAppendedZone): bool
    {
        if ($left === $right) {
            return true;
        }

        if (!$allowAppendedZone || $zone === '') {
            return false;
        }

        return $left === $right . '.' . $zone
            || $right === $left . '.' . $zone;
    }

    /**
     * Compare two parsed MX answers with optional relaxed target equivalence.
     *
     * @param array{priority:int,target:string} $left
     * @param array{priority:int,target:string} $right
     */
    private static function mxRecordEquivalent(array $left, array $right, string $zone, bool $allowAppendedZone): bool
    {
        if ($left['priority'] !== $right['priority']) {
            return false;
        }

        return self::hostEquivalent($left['target'], $right['target'], $zone, $allowAppendedZone);
    }

    /**
     * Normalize a hostname for matching, optionally removing one appended zone suffix.
     */
    private static function normalizeHostForComparison(string $host, string $zone, bool $allowAppendedZone): string
    {
        $normalized = strtolower(rtrim(trim($host), '.'));

        if (!$allowAppendedZone || $zone === '') {
            return $normalized;
        }

        $suffix = '.' . $zone;
        if (str_ends_with($normalized, $suffix)) {
            return substr($normalized, 0, -strlen($suffix));
        }

        return $normalized;
    }

    /**
     * Compare two parsed SRV answers with optional relaxed target equivalence.
     *
     * @param array{priority:int,weight:int,port:int,target:string} $left
     * @param array{priority:int,weight:int,port:int,target:string} $right
     */
    private static function srvRecordEquivalent(array $left, array $right, string $zone, bool $allowAppendedZone): bool
    {
        if ($left['priority'] !== $right['priority']
            || $left['weight'] !== $right['weight']
            || $left['port'] !== $right['port']) {
            return false;
        }

        if ($left['target'] === $right['target']) {
            return true;
        }

        if (!$allowAppendedZone || $zone === '') {
            return false;
        }

        return self::hostEquivalent($left['target'], $right['target'], $zone, true);
    }

    /**
     * Canonicalize TXT style rdata by concatenating quoted chunks.
     *
     * DNS TXT records may be returned as multiple quoted strings when longer
     * values are split at different offsets by different servers. For compare
     * purposes we join those chunks into one string and ignore quote layout.
     */
    private static function normalizeTxtRdata(string $rdata): string
    {
        $rdata = trim($rdata);

        if ($rdata === '') {
            return $rdata;
        }

        // Capture each quoted chunk and concatenate with no separator.
        if (preg_match_all('/"((?:[^"\\\\]|\\\\.)*)"/', $rdata, $m) && !empty($m[1])) {
            $chunks = array_map(
                static fn(string $part): string => stripcslashes($part),
                $m[1]
            );
            return implode('', $chunks);
        }

        // Fallback for unusual output formats with no quotes.
        return preg_replace('/\s+/', ' ', $rdata) ?? $rdata;
    }

    // -------------------------------------------------------------------------
    // Core parsing
    // -------------------------------------------------------------------------

    /**
     * Parse the full output of a dig command into a structured array.
     *
     * Parses the sections produced by:
     *   dig @server fqdn type +time=N +tries=N +noall +answer +comments +stats
     *
     * Returns:
     *   status        — NOERROR | SERVFAIL | NXDOMAIN | REFUSED | '' (timeout)
     *   flags         — ['qr'=>bool, 'aa'=>bool, 'tc'=>bool, 'rd'=>bool, 'ra'=>bool, 'ad'=>bool]
     *   query_time_ms — integer milliseconds, -1 if unavailable
     *   server        — IP/hostname reported in ;; SERVER line
     *   answers       — flat list of answer values (rdata only)
     *   ttl           — TTL from first answer record, 0 if none
     *   raw           — original unparsed output
     *
     * @param string $output Raw dig stdout.
     * @return array{status:string, flags:array<string,bool>, query_time_ms:int, server:string, answers:list<string>, ttl:int, raw:string}
     */
    public static function parseDigOutput(string $output): array
    {
        $result = [
            'status'        => '',
            'flags'         => ['qr' => false, 'aa' => false, 'tc' => false, 'rd' => false, 'ra' => false, 'ad' => false],
            'query_time_ms' => -1,
            'server'        => '',
            'answers'       => [],
            'ttl'           => 0,
            'raw'           => $output,
        ];

        if (trim($output) === '') {
            return $result;
        }

        // Status code — e.g. ";; ->>HEADER<<- opcode: QUERY, status: NOERROR"
        if (preg_match('/status:\s+([A-Z]+)/', $output, $m)) {
            $result['status'] = $m[1];
        }

        // Flags line — e.g. ";; flags: qr aa rd; QUERY: 1..."
        if (preg_match('/;;\s+flags:\s+([^;]+)/i', $output, $m)) {
            $flagStr = strtolower($m[1]);
            foreach (array_keys($result['flags']) as $flag) {
                $result['flags'][$flag] = (bool) preg_match('/\b' . $flag . '\b/', $flagStr);
            }
        }

        // Query time — e.g. ";; Query time: 12 msec"
        if (preg_match('/Query time:\s+(\d+)\s+msec/i', $output, $m)) {
            $result['query_time_ms'] = (int) $m[1];
        }

        // Server — e.g. ";; SERVER: 8.8.8.8#53(8.8.8.8)"
        if (preg_match('/;;\s+SERVER:\s+([^\s#(]+)/i', $output, $m)) {
            $result['server'] = $m[1];
        }

        // Answer section — lines that are NOT comments (don't start with ;;)
        // Format: name  TTL  IN  type  rdata
        $lines = explode("\n", $output);
        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '' || str_starts_with($line, ';')) {
                continue;
            }

            // Match: qname  ttl  IN  type  rdata...
            if (preg_match('/^\S+\s+(\d+)\s+IN\s+\S+\s+(.+)$/i', $line, $m)) {
                if ($result['ttl'] === 0) {
                    $result['ttl'] = (int) $m[1];
                }
                $result['answers'][] = trim($m[2]);
            }
        }

        return $result;
    }

    // -------------------------------------------------------------------------
    // Parallel execution
    // -------------------------------------------------------------------------

    /**
     * Run multiple shell commands concurrently using proc_open.
     *
     * @param array<string, string> $commands  Map of key => shell command string.
     * @return array<string, string>           Map of key => stdout output.
     */
    public static function runParallel(array $commands): array
    {
        $procs   = [];
        $pipes   = [];
        $outputs = [];

        foreach ($commands as $key => $cmd) {
            $descriptors = [
                0 => ['pipe', 'r'],  // stdin
                1 => ['pipe', 'w'],  // stdout
                2 => ['pipe', 'w'],  // stderr
            ];

            $proc = proc_open($cmd, $descriptors, $pipeSet);

            if (is_resource($proc)) {
                fclose($pipeSet[0]);
                stream_set_blocking($pipeSet[1], false);
                stream_set_blocking($pipeSet[2], false);
                $procs[$key]   = $proc;
                $pipes[$key]   = [$pipeSet[1], $pipeSet[2]];
                $outputs[$key] = '';
            }
        }

        // Poll until all processes finish
        $maxWait = (self::DIG_TIME + 1) * count($commands) * 1000000; // microseconds
        $elapsed = 0;

        while (!empty($procs) && $elapsed < $maxWait) {
            foreach ($procs as $key => $proc) {
                $outputs[$key] .= (string) fread($pipes[$key][0], 8192);
                $outputs[$key] .= (string) fread($pipes[$key][1], 8192);

                $status = proc_get_status($proc);
                if (!$status['running']) {
                    // Drain any remaining output
                    $outputs[$key] .= (string) stream_get_contents($pipes[$key][0]);
                    $outputs[$key] .= (string) stream_get_contents($pipes[$key][1]);
                    fclose($pipes[$key][0]);
                    fclose($pipes[$key][1]);
                    proc_close($proc);
                    unset($procs[$key]);
                }
            }

            if (!empty($procs)) {
                usleep(10000); // 10ms poll interval
                $elapsed += 10000;
            }
        }

        // Force-close any processes that ran over time
        foreach ($procs as $key => $proc) {
            $outputs[$key] .= (string) stream_get_contents($pipes[$key][0]);
            $outputs[$key] .= (string) stream_get_contents($pipes[$key][1]);
            fclose($pipes[$key][0]);
            fclose($pipes[$key][1]);
            proc_close($proc);
        }

        return $outputs;
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    /**
     * Build a standard dig command string.
     *
     * @param string $server  Hostname or IP.
     * @param string $fqdn    Name to query.
     * @param string $type    Record type.
     * @return string
     */
    private static function buildDigCmd(string $server, string $fqdn, string $type): string
    {
        return sprintf(
            'dig @%s %s %s +norec +time=%d +tries=%d +noall +answer +comments +stats',
            escapeshellarg($server),
            escapeshellarg($fqdn),
            escapeshellarg($type),
            self::DIG_TIME,
            self::DIG_TRIES
        );
    }

    /**
     * Execute a shell command and return its combined stdout.
     *
     * @param string $cmd
     * @return string
     */
    private static function exec(string $cmd): string
    {
        $output = shell_exec($cmd . ' 2>&1');
        return $output ?? '';
    }

    /**
     * Extract the SOA serial number from an answer array.
     * SOA RDATA: mname rname serial refresh retry expire minimum
     *
     * @param list<string> $answers
     * @return string  The serial as a string, or empty string if not found.
     */
    private static function extractSoaSerial(array $answers): string
    {
        foreach ($answers as $answer) {
            $parts = preg_split('/\s+/', trim($answer));
            if (isset($parts[2]) && ctype_digit($parts[2])) {
                return $parts[2];
            }
        }

        return '';
    }

    /**
     * Parse all seven fields from a SOA RDATA string.
     * SOA RDATA: mname rname serial refresh retry expire minimum
     *
     * @param string $rdata
     * @return array{mname:string, rname:string, serial:string, refresh:int, retry:int, expire:int, minimum:int}
     */
    private static function parseSoaFields(string $rdata): array
    {
        $parts = preg_split('/\s+/', trim($rdata));
        return [
            'mname'   => $parts[0] ?? '',
            'rname'   => $parts[1] ?? '',
            'serial'  => $parts[2] ?? '',
            'refresh' => (int) ($parts[3] ?? 0),
            'retry'   => (int) ($parts[4] ?? 0),
            'expire'  => (int) ($parts[5] ?? 0),
            'minimum' => (int) ($parts[6] ?? 0),
        ];
    }
}
