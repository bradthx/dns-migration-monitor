<?php
/**
 * RecordParser — parses records.txt into domain-grouped records.
 *
 * File format (TSV, tab-separated):
 *   domain  name  type  ttl  value  [... trailing tabs ignored]
 *
 * A blank name column means the record is an apex (@) record —
 * the query target is the domain itself.
 *
 * Copyright (c) 2026 Brad Boegler <bradthx@gmail.com>. GNU GPLv3.
 */

declare(strict_types=1);

class RecordParser
{
    /**
     * Parse a records file and return records grouped by domain.
     *
     * Returns an associative array keyed by domain name. Each value is an
     * array of record entries:
     *   [
     *     'domain' => string,
     *     'name'   => string,   // subdomain label, empty string for apex
     *     'fqdn'   => string,   // full query target (name.domain or just domain)
     *     'type'   => string,   // A, AAAA, CNAME, TXT, MX, etc.
     *     'ttl'    => int,
     *     'value'  => string,
     *   ]
     *
     * @param string $filePath Absolute path to the records file.
     * @return array<string, list<array<string,mixed>>>
     * @throws RuntimeException If the file cannot be read.
     */
    public static function parseFile(string $filePath): array
    {
        if (!is_readable($filePath)) {
            throw new RuntimeException("Cannot read records file: {$filePath}");
        }

        $lines   = file($filePath, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        $grouped = [];

        foreach ($lines as $lineNum => $line) {
            $parsed = self::parseRecordLine($line);
            if ($parsed === null) {
                continue;
            }

            $domain = $parsed['domain'];
            $name   = $parsed['name'];
            $type   = $parsed['type'];
            $ttl    = $parsed['ttl'];
            $value  = $parsed['value'];

            // Build the fully qualified query target
            $fqdn = ($name === '') ? $domain : "{$name}.{$domain}";

            $grouped[$domain][] = [
                'domain' => $domain,
                'name'   => $name,
                'fqdn'   => $fqdn,
                'type'   => $type,
                'ttl'    => $ttl,
                'value'  => $value,
            ];
        }

        return $grouped;
    }

    /**
     * Parse one record line from either tab separated or space separated input.
     *
     * Accepted layouts:
     *   domain\tname\ttype\tttl\tvalue
     *   domain  name  type  ttl  value
     *   domain  type  ttl  value   (apex record with empty name)
     *
     * @return array{domain:string,name:string,type:string,ttl:int,value:string}|null
     */
    private static function parseRecordLine(string $line): ?array
    {
        $line = trim($line);

        if ($line === '' || str_starts_with($line, '#')) {
            return null;
        }

        $domain = '';
        $name   = '';
        $type   = '';
        $ttl    = 0;
        $value  = '';

        if (str_contains($line, "\t")) {
            // Tab separated input: domain, name, type, ttl, value
            $cols   = explode("\t", $line);
            $domain = trim($cols[0] ?? '');
            $name   = trim($cols[1] ?? '');
            $type   = strtoupper(trim($cols[2] ?? ''));
            $ttl    = (int) trim($cols[3] ?? '0');
            $value  = trim($cols[4] ?? '');
        } else {
            // Space separated input. Limit to 5 tokens so value keeps spaces.
            $parts = preg_split('/\s+/', $line, 5);
            if (!is_array($parts)) {
                return null;
            }

            if (count($parts) >= 5) {
                $domain = trim($parts[0]);
                $name   = trim($parts[1]);
                $type   = strtoupper(trim($parts[2]));
                $ttl    = (int) trim($parts[3]);
                $value  = trim($parts[4]);
            } elseif (count($parts) === 4) {
                // Apex row without name column: domain type ttl value
                $domain = trim($parts[0]);
                $name   = '';
                $type   = strtoupper(trim($parts[1]));
                $ttl    = (int) trim($parts[2]);
                $value  = trim($parts[3]);
            } else {
                return null;
            }
        }

        // Value can be blank in some source exports. Domain and type are required.
        if ($domain === '' || $type === '') {
            return null;
        }

        return [
            'domain' => $domain,
            'name'   => $name,
            'type'   => $type,
            'ttl'    => $ttl,
            'value'  => $value,
        ];
    }

    /**
     * Return a flat (non-grouped) list of all records from a file.
     *
     * @param string $filePath
     * @return list<array<string,mixed>>
     */
    public static function parseFlat(string $filePath): array
    {
        $grouped = self::parseFile($filePath);
        $flat    = [];

        foreach ($grouped as $records) {
            foreach ($records as $record) {
                $flat[] = $record;
            }
        }

        return $flat;
    }

    /**
     * Format a parsed record back into the tab separated input layout.
     *
     * @param array{domain?:string,name?:string,type?:string,ttl?:int|string,value?:string} $record
     */
    public static function formatRecordLine(array $record): string
    {
        return implode("\t", [
            (string) ($record['domain'] ?? ''),
            (string) ($record['name'] ?? ''),
            (string) ($record['type'] ?? ''),
            (string) ($record['ttl'] ?? ''),
            (string) ($record['value'] ?? ''),
        ]);
    }

    /**
     * Return just the unique domain names found in the file.
     *
     * @param string $filePath
     * @return list<string>
     */
    public static function getDomains(string $filePath): array
    {
        return array_keys(self::parseFile($filePath));
    }
}
