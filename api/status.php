<?php
/**
 * api/status.php — Serves the current DNS check status as JSON.
 *
 * Returns the contents of data/status.json with appropriate headers.
 * Responds with a 404 if no status data has been generated yet, and
 * a 503 if the data is considered stale (older than 10 minutes).
 *
 * Only GET requests are accepted.
 *
 * Copyright (c) 2026 Brad Boegler <bradthx@gmail.com>. GNU GPLv3.
 */

declare(strict_types=1);

$statusFile  = __DIR__ . '/../data/status.json';
$recordsFile = __DIR__ . '/../records.txt';
$lockFile    = __DIR__ . '/../data/.runner.lock';
$runnerPath  = __DIR__ . '/../runner.php';

// How often (in seconds) to re-run DNS checks regardless of record changes.
// This keeps data fresh without requiring a cron job.
const AUTO_RECHECK_INTERVAL = 300; // 5 minutes

// Only allow GET, POST, DELETE
if (!in_array($_SERVER['REQUEST_METHOD'], ['GET', 'POST', 'DELETE'], true)) {
    http_response_code(405);
    header('Allow: GET, POST, DELETE');
    header('Content-Type: application/json');
    echo json_encode(['error' => 'Method not allowed']);
    exit;
}

/**
 * Return true if the given PID is a running process.
 */
function pidIsAlive(int $pid): bool
{
    // posix_kill with signal 0 checks for process existence without signalling
    return $pid > 0 && function_exists('posix_kill') && posix_kill($pid, 0);
}

/**
 * Return true when PID appears to be the runner process for this project.
 * This avoids false positives when a stale PID is later reused by another process.
 */
function pidLooksLikeRunner(int $pid, string $runnerPath): bool
{
    if ($pid <= 0) {
        return false;
    }

    $cmdlinePath = '/proc/' . $pid . '/cmdline';
    if (!is_readable($cmdlinePath)) {
        return false;
    }

    $cmdline = (string) file_get_contents($cmdlinePath);
    if ($cmdline === '') {
        return false;
    }

    // /proc/<pid>/cmdline is NUL-separated.
    $normalized = str_replace("\0", ' ', $cmdline);
    return str_contains($normalized, basename($runnerPath));
}

/**
 * Return true if a valid, non-orphaned lock file is present.
 * Automatically removes the lock file if the stored PID is no longer running.
 */
function runnerIsLocked(string $lockFile, string $runnerPath): bool
{
    if (!file_exists($lockFile)) {
        return false;
    }

    $pid = (int) trim((string) file_get_contents($lockFile));

    if (!pidIsAlive($pid) || !pidLooksLikeRunner($pid, $runnerPath)) {
        // Orphaned lock — previous runner exited without cleaning up.
        // Fall back to truncation if unlink fails due to cross-owner permissions.
        if (!@unlink($lockFile)) {
            file_put_contents($lockFile, '');
        }
        return false;
    }

    return true;
}

/**
 * Spawn runner.php in the background and write a lock file to prevent
 * duplicate concurrent runs.
 */
function spawnRunner(string $runnerPath, string $lockFile): void
{
    // PHP_BINARY under FPM points to the FPM binary, not the CLI php.
    // PHP_BINDIR is the directory containing both, so appending '/php' always
    // gives the correct CLI binary regardless of how the request was served.
    $php = PHP_BINDIR . '/php';
    if (!is_executable($php)) {
        $php = PHP_BINARY; // fallback
    }
    $cmd = escapeshellarg($php) . ' ' . escapeshellarg($runnerPath);
    // nohup ensures the child survives if the parent (web server) recycles
    $fullCmd = 'nohup ' . $cmd . ' > /dev/null 2>&1 & echo $!';
    exec($fullCmd, $output);
    $spawnedPid = (int) ($output[0] ?? 0);
    // Store the runner's own PID (not the API process PID) for accurate liveness checks
    file_put_contents($lockFile, (string) $spawnedPid);
}

// DELETE /api/status.php — kill the currently running scan
if ($_SERVER['REQUEST_METHOD'] === 'DELETE') {
    header('Content-Type: application/json');
    if (!file_exists($lockFile)) {
        echo json_encode(['status' => 'not_running']);
        exit;
    }
    $pid = (int) trim((string) file_get_contents($lockFile));
    if ($pid > 0 && function_exists('posix_kill')) {
        posix_kill($pid, SIGTERM);
    }
    // Clear the lock file so the next run can proceed
    @unlink($lockFile);
    echo json_encode(['status' => 'stopped', 'pid' => $pid]);
    exit;
}

// POST /api/status.php — force-trigger the runner immediately
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    header('Content-Type: application/json');
    if (runnerIsLocked($lockFile, $runnerPath)) {
        http_response_code(409);
        echo json_encode(['status' => 'already_running', 'message' => 'Runner is already active.']);
    } else {
        spawnRunner($runnerPath, $lockFile);
        http_response_code(202);
        echo json_encode(['status' => 'started', 'message' => 'Runner started.']);
    }
    exit;
}

// Auto-trigger runner when:
//   (a) records file is newer than status (records were added/removed), or
//   (b) status is older than AUTO_RECHECK_INTERVAL (periodic re-check)
if (!runnerIsLocked($lockFile, $runnerPath) && file_exists($statusFile)) {
    $statusMtime  = filemtime($statusFile);
    $recordsMtime = file_exists($recordsFile) ? filemtime($recordsFile) : 0;
    $dataAge      = time() - $statusMtime;

    if ($recordsMtime > $statusMtime || $dataAge >= AUTO_RECHECK_INTERVAL) {
        spawnRunner($runnerPath, $lockFile);
    }
}

// Auto-trigger on first run when no status file exists yet
if (!file_exists($statusFile)) {
    if (!runnerIsLocked($lockFile, $runnerPath)) {
        spawnRunner($runnerPath, $lockFile);
    }

    http_response_code(202);
    header('Content-Type: application/json');
    echo json_encode([
        'status'  => 'initializing',
        'message' => 'First run in progress — check back in a few seconds.',
    ]);
    exit;
}

$mtime = filemtime($statusFile);

// Stale check: warn if data is older than 10 minutes but still serve it
$stale     = (time() - $mtime) > 600;
$lastModified = gmdate('D, d M Y H:i:s T', $mtime);

header('Content-Type: application/json; charset=utf-8');
header('Last-Modified: ' . $lastModified);
header('Cache-Control: no-cache, must-revalidate');
header('X-Data-Stale: ' . ($stale ? 'true' : 'false'));
header('X-Runner-Active: ' . (runnerIsLocked($lockFile, $runnerPath) ? 'true' : 'false'));

// Conditional GET support
if (isset($_SERVER['HTTP_IF_MODIFIED_SINCE'])) {
    $ifModifiedSince = strtotime($_SERVER['HTTP_IF_MODIFIED_SINCE']);
    if ($ifModifiedSince !== false && $mtime <= $ifModifiedSince) {
        http_response_code(304);
        exit;
    }
}

$json = file_get_contents($statusFile);

if ($json === false) {
    http_response_code(500);
    echo json_encode(['error' => 'Failed to read status file.']);
    exit;
}

echo $json;
