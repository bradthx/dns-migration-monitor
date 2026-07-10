<?php
/**
 * ServerParser — loads nameserver lists from the two provider files.
 *
 * Both files use the same flexible format. Each line contains a hostname
 * (or bare IP address) as the first field, with optional IPv4 and IPv6
 * addresses as additional tab/space-separated columns:
 *
 *   hostname [ipv4] [ipv6]
 *
 * Examples (all valid):
 *   ns10.example.com
 *   ns10.example.com   203.0.113.1
 *   ns10.example.com   203.0.113.1   2001:db8::1
 *   198.51.100.10
 *
 * Copyright (c) 2026 Brad Boegler <bradthx@gmail.com>. GNU GPLv3.
 */

declare(strict_types=1);

class ServerParser
{
    /**
     * Parse a nameserver list file into a structured array.
     *
     * Each entry contains:
     *   [
     *     'hostname' => string,   // First column — hostname or bare IP used for queries
     *     'ipv4'     => string,   // Optional IPv4 address from remaining columns
     *     'ipv6'     => string,   // Optional IPv6 address from remaining columns
     *   ]
     *
     * @param string $filePath
     * @return list<array{hostname:string, ipv4:string, ipv6:string}>
     * @throws RuntimeException
     */
    public static function parseServers(string $filePath): array
    {
        if (!is_readable($filePath)) {
            throw new RuntimeException("Cannot read servers file: {$filePath}");
        }

        $servers = [];
        $lines   = file($filePath, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);

        foreach ($lines as $line) {
            // Strip inline comments
            $line = trim(preg_replace('/#.*$/', '', $line) ?? $line);
            if ($line === '') {
                continue;
            }

            $cols     = preg_split('/\s+/', $line);
            $hostname = trim($cols[0] ?? '');

            if ($hostname === '') {
                continue;
            }

            // Scan remaining columns for IPv4 and IPv6 addresses
            $ipv4 = '';
            $ipv6 = '';

            foreach (array_slice($cols, 1) as $col) {
                $col = trim($col);
                if ($col === '') continue;
                if (self::isIPv6($col) && $ipv6 === '') {
                    $ipv6 = $col;
                } elseif (self::isIPv4($col) && $ipv4 === '') {
                    $ipv4 = $col;
                }
            }

            $servers[] = [
                'hostname' => $hostname,
                'ipv4'     => $ipv4,
                'ipv6'     => $ipv6,
            ];
        }

        return $servers;
    }

    /**
     * Parse a Provider 1 server list. Alias for parseServers().
     *
     * @param string $filePath
     * @return list<array{hostname:string, ipv4:string, ipv6:string}>
     */
    public static function parseProvider1(string $filePath): array
    {
        return self::parseServers($filePath);
    }

    /**
     * Parse a Provider 2 server list. Returns hostnames grouped by address
     * family for backward compatibility.
     *
     * @param string $filePath
     * @return array{ipv4:list<string>, ipv6:list<string>}
     */
    public static function parseProvider2(string $filePath): array
    {
        $servers = self::parseServers($filePath);
        $ipv4    = [];
        $ipv6    = [];

        foreach ($servers as $s) {
            // If the hostname itself is an IP, classify it directly
            if (self::isIPv6($s['hostname'])) {
                $ipv6[] = $s['hostname'];
            } elseif (self::isIPv4($s['hostname'])) {
                $ipv4[] = $s['hostname'];
            } else {
                // Named host: use the associated IP if available, otherwise the hostname
                if ($s['ipv4'] !== '') $ipv4[] = $s['ipv4'];
                if ($s['ipv6'] !== '') $ipv6[] = $s['ipv6'];
                // If no IPs listed, fall back to hostname in ipv4 list so it is still queryable
                if ($s['ipv4'] === '' && $s['ipv6'] === '') {
                    $ipv4[] = $s['hostname'];
                }
            }
        }

        return ['ipv4' => $ipv4, 'ipv6' => $ipv6];
    }

    /**
    * Return a flat list of all server hostnames (first column) from a file.
    * Works for both provider files.
     *
     * @param string $filePath
     * @return list<string>
     */
    public static function getHostnames(string $filePath): array
    {
        return array_column(self::parseServers($filePath), 'hostname');
    }

    /**
     * Provider 1 alias of getHostnames().
     *
     * @param string $filePath
     * @return list<string>
     */
    public static function getProvider1Hostnames(string $filePath): array
    {
        return self::getHostnames($filePath);
    }

    /**
     * Return a flat list of all Provider 2 IPv4 addresses.
     *
     * @param string $filePath
     * @return list<string>
     */
    public static function getProvider2IPv4(string $filePath): array
    {
        return self::parseProvider2($filePath)['ipv4'];
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private static function isIPv4(string $s): bool
    {
        return (bool) preg_match('/^\d{1,3}(\.\d{1,3}){3}$/', $s);
    }

    private static function isIPv6(string $s): bool
    {
        return str_contains($s, ':');
    }
}
