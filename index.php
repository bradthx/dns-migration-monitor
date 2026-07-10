<?php
/**
 * DNS Migration Monitor — Dashboard
 *
 * Serves the main dashboard shell. Data is loaded asynchronously via
 * api/status.php and rendered by assets/js/dashboard.js.
 *
 * Start the development server from the project root:
 *   php -S localhost:8080
 *
 * Copyright (c) 2026 Brad Boegler <bradthx@gmail.com>. GNU GPLv3.
 */

declare(strict_types=1);

/**
 * Parse configured server lines from a file.
 * Supports both formats:
 *   hostname [ipv4] [ipv6]
 *   ip-only
 *
 * @return array<int, array{hostname:string, ipv4:string, ipv6:string}>
 */
function parseServerLines(string $filePath): array
{
    if (!is_readable($filePath)) {
        return [];
    }

    $content = (string) file_get_contents($filePath);
    if ($content === '') {
        return [];
    }

    $rows = [];
    $lines = preg_split('/\R/', $content) ?: [];

    foreach ($lines as $line) {
        $line = trim((string) preg_replace('/#.*$/', '', $line));
        if ($line === '') {
            continue;
        }

        $cols = preg_split('/\s+/', $line) ?: [];
        $hostname = trim($cols[0] ?? '');
        if ($hostname === '') {
            continue;
        }

        $ipv4 = '';
        $ipv6 = '';
        foreach (array_slice($cols, 1) as $col) {
            if ($ipv4 === '' && filter_var($col, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $ipv4 = $col;
                continue;
            }
            if ($ipv6 === '' && filter_var($col, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
                $ipv6 = $col;
            }
        }

        $rows[] = [
            'hostname' => $hostname,
            'ipv4'     => $ipv4,
            'ipv6'     => $ipv6,
        ];
    }

    return $rows;
}

$provider1Configured = parseServerLines(__DIR__ . '/dns_provider1_servers.txt');
$provider2Configured  = parseServerLines(__DIR__ . '/dns_provider2_servers.txt');
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>DNS Migration Monitor</title>
    <link rel="stylesheet" href="assets/css/dashboard.css">
</head>
<body>

<!-- =========================================================
     Header
     ========================================================= -->
<header class="header">
    <div class="header-title">
        <span class="dot" id="status-dot"></span>
        DNS Migration Monitor
    </div>
    <div class="header-meta">
        <span>Last run: <strong id="last-run-ts">—</strong></span>
        <span>Refresh in: <span class="badge" id="next-refresh">—</span></span>
        <button class="run-btn export-btn" id="export-pdf-btn" title="Export current dashboard view to PDF">⎙ Export PDF</button>
        <span class="scanning-indicator" id="scanning-indicator"><span class="scan-dot"></span> Scanning…</span>
        <button class="run-btn stop-btn" id="stop-btn" title="Kill the currently running scan">&#9632; Stop</button>
        <button class="run-btn" id="run-btn" title="Force a fresh DNS check run">&#9654; Run Now</button>
    </div>
</header>

<!-- =========================================================
     Main content
     ========================================================= -->
<main class="main">

    <!-- Stale data warning -->
    <div class="stale-banner" id="stale-banner">
        ⚠ Status data is more than 5 minutes old. Check that the runner cron job is executing correctly.
    </div>

    <!-- Summary cards -->
    <div class="summary-grid" id="summary-grid">
        <!-- Populated by dashboard.js -->
    </div>

    <!-- Provider health bars -->
    <div class="health-row">
        <div class="health-card" id="health-provider1">
            <!-- Populated by dashboard.js -->
        </div>
        <div class="health-card" id="health-provider2">
            <!-- Populated by dashboard.js -->
        </div>
    </div>

    <!-- Nameserver list panel -->
    <div class="servers-row" id="servers-row">
        <div class="servers-card" id="servers-provider1">
            <div class="soa-card-header">
                <span class="soa-card-title">DNS Provider 1 — Nameservers</span>
                <span class="servers-count-badge"><?= count($provider1Configured) ?> servers</span>
            </div>
            <ul class="servers-list">
            <?php foreach ($provider1Configured as $srv): ?>
                <li class="servers-list-item">
                    <span class="servers-hostname"><?= htmlspecialchars($srv['hostname']) ?></span>
                    <span class="servers-meta">IPv4: <?= $srv['ipv4'] !== '' ? htmlspecialchars($srv['ipv4']) : '—' ?> | IPv6: <?= $srv['ipv6'] !== '' ? htmlspecialchars($srv['ipv6']) : '—' ?></span>
                </li>
            <?php endforeach; ?>
            </ul>
        </div>
        <div class="servers-card" id="servers-provider2">
            <div class="soa-card-header">
                <span class="soa-card-title">DNS Provider 2 — Nameservers</span>
                <span class="servers-count-badge"><?= count($provider2Configured) ?> servers</span>
            </div>
            <ul class="servers-list">
            <?php foreach ($provider2Configured as $srv): ?>
                <li class="servers-list-item">
                    <span class="servers-hostname"><?= htmlspecialchars($srv['hostname']) ?></span>
                    <span class="servers-meta">IPv4: <?= $srv['ipv4'] !== '' ? htmlspecialchars($srv['ipv4']) : '—' ?> | IPv6: <?= $srv['ipv6'] !== '' ? htmlspecialchars($srv['ipv6']) : '—' ?></span>
                </li>
            <?php endforeach; ?>
            </ul>
        </div>
    </div>

    <!-- SOA overview panel -->
    <div class="soa-row" id="soa-row">
        <div class="soa-card" id="soa-provider1">
            <!-- Populated by dashboard.js -->
        </div>
        <div class="soa-card" id="soa-provider2">
            <!-- Populated by dashboard.js -->
        </div>
    </div>

    <!-- Domain table -->
    <div class="table-wrap">
        <div class="table-toolbar">
            <span class="table-toolbar-title">DNS Records</span>
            <div class="table-toolbar-controls">
                <select id="match-filter" class="match-filter" aria-label="Filter by match status">
                    <option value="all">Match: ALL</option>
                    <option value="mismatch">Match: Not Matching</option>
                    <option value="match">Match: Matching</option>
                </select>
                <input
                    type="text"
                    id="filter-input"
                    class="filter-input"
                    placeholder="Filter by domain…"
                    autocomplete="off"
                    spellcheck="false"
                >
            </div>
        </div>

        <!-- Loading overlay — shown until first data arrives -->
        <div class="state-overlay" id="loading-overlay">
            <div class="spinner"></div>
            <span>Loading DNS status…</span>
        </div>

        <!-- Error overlay — shown on fetch failure -->
        <div class="state-overlay" id="error-overlay" style="display:none">
            <span style="font-size:28px;color:#f85149">✕</span>
            <span class="error-msg">Could not load status data.</span>
            <span style="color:var(--text-muted);font-size:12px">
                Make sure <code>php runner.php</code> has been run at least once.
            </span>
        </div>

        <table id="domain-table" style="display:table">
            <thead>
                <tr>
                    <th>Domain</th>
                    <th>Records</th>
                    <th>DNS Provider 1</th>
                    <th>DNS Provider 2</th>
                    <th>Match</th>
                    <th>SOA (DNS Provider 1/Provider 2)</th>
                    <th>DNSSEC</th>
                    <th>TCP</th>
                    <th>AA</th>
                    <th>Public DNS</th>
                    <th>Latency</th>
                    <th>Alerts</th>
                    <th></th>
                </tr>
            </thead>
            <tbody id="domain-tbody">
                <!-- Populated by dashboard.js -->
            </tbody>
        </table>
    </div>

</main>

<script src="assets/js/dashboard.js"></script>
</body>
</html>
