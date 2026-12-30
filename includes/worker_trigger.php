<?php
/**
 * Launch the scan worker in the background.
 *
 * Called right after a scan is queued so it starts at once. The queue and
 * worker design is kept (the report describes it, and the status card still
 * animates Queued -> Scanning -> Completed); this only removes the need to run
 * the worker by hand. The call returns immediately: the worker runs detached
 * and processes one pending URL scan and one pending code scan.
 *
 * Several workers may run at once with no harm: the worker locks the pending
 * row it takes (SELECT ... FOR UPDATE), so two workers never process the same
 * scan.
 */
require_once __DIR__ . '/../config/ml.php';

function trigger_scan_worker(): void
{
    $php = defined('WORKER_PHP_PATH') ? WORKER_PHP_PATH : PHP_BINARY;
    $script = realpath(__DIR__ . '/../worker/run_scans.php');
    if (!$script || !is_file($php)) {
        error_log('Scan worker not launched: php or worker script path invalid.');
        return;
    }
    try {
        if (stripos(PHP_OS, 'WIN') === 0) {
            // start /B launches a detached process with no new window and returns
            // at once. The empty "" is the (unused) window title start expects.
            $cmd = 'cmd /C start /B "" ' . escapeshellarg($php) . ' ' . escapeshellarg($script);
            $handle = popen($cmd, 'r');
            if (is_resource($handle)) {
                pclose($handle);
            }
        } else {
            exec(escapeshellarg($php) . ' ' . escapeshellarg($script) . ' > /dev/null 2>&1 &');
        }
    } catch (Throwable $e) {
        error_log('Scan worker launch failed: ' . $e->getMessage());
    }
}
