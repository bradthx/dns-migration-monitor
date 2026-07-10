<?php
/**
 * watch.php — Poll input files for changes and re-run runner.php automatically.
 * Usage: php watch.php
 */

$watchFiles = [
    __DIR__ . '/records.txt',
    __DIR__ . '/dns_provider1_servers.txt',
    __DIR__ . '/dns_provider2_servers.txt',
];

$pollInterval = 2; // seconds between mtime checks

function mtimes(array $files): array {
    $m = [];
    foreach ($files as $f) {
        clearstatcache(true, $f);
        $m[$f] = file_exists($f) ? filemtime($f) : 0;
    }
    return $m;
}

$runnerLock   = __DIR__ . '/data/.runner.lock';
$runnerScript = __DIR__ . '/runner.php';

function runnerBusy(string $lock): bool {
    if (!file_exists($lock)) return false;
    $pid = (int) trim(file_get_contents($lock));
    return $pid > 0 && posix_kill($pid, 0);
}

function spawnRunner(string $script): void {
    $cmd = 'nohup php ' . escapeshellarg($script) . ' > /dev/null 2>&1 & echo $!';
    $pid = (int) trim(shell_exec($cmd));
    echo date('H:i:s') . "  runner started (PID $pid)\n";
}

echo "Watching input files for changes (Ctrl+C to stop)...\n";
foreach ($watchFiles as $f) {
    echo "  $f\n";
}
echo "\n";

$prev = mtimes($watchFiles);

// Run once on startup so the dashboard is immediately current.
if (!runnerBusy($runnerLock)) {
    echo date('H:i:s') . "  initial run\n";
    spawnRunner($runnerScript);
}

while (true) {
    sleep($pollInterval);
    $curr = mtimes($watchFiles);

    $changed = [];
    foreach ($watchFiles as $f) {
        if ($curr[$f] !== $prev[$f]) {
            $changed[] = basename($f);
        }
    }

    if ($changed) {
        $prev = $curr;
        echo date('H:i:s') . "  changed: " . implode(', ', $changed) . "\n";
        if (runnerBusy($runnerLock)) {
            echo date('H:i:s') . "  runner already running — will pick up on next poll\n";
        } else {
            spawnRunner($runnerScript);
        }
    }
}
