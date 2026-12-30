<?php
// Machine-learning bridge settings.
// PYTHON_PATH: full path to python.exe. Apache may not see the same PATH as your
// terminal, so a full path is safest. Find yours with:  py -3 -c "import sys;print(sys.executable)"
// Override with the VSCANNER_PYTHON environment variable. Defaults: /usr/bin/python3 on Linux, python on Windows.
define('ML_PYTHON_PATH', getenv('VSCANNER_PYTHON') ?: (DIRECTORY_SEPARATOR === '/' ? '/usr/bin/python3' : 'python'));
const ML_PREDICT_SCRIPT = __DIR__ . '/../ml/predict.py';
// A payload is treated as an attack only when the Random Forest is at least this sure.
const ML_CONFIDENCE_THRESHOLD = 70.0;
// Seconds to wait for Python before failing secure (blocking the request).
const ML_TIMEOUT_SECONDS = 15;
// Longest payload sent to the model (the model only reads the first 2000 characters).
const ML_MAX_PAYLOAD = 2000;
// Full path to php.exe. Used to launch worker/run_scans.php in the background right
// after a scan is queued, so scans run immediately without waiting for a manual run.
// Override with VSCANNER_PHP. Defaults: /usr/bin/php on Linux, the XAMPP php.exe on Windows.
define('WORKER_PHP_PATH', getenv('VSCANNER_PHP') ?: (DIRECTORY_SEPARATOR === '/' ? '/usr/bin/php' : 'C:\\xampp\\php\\php.exe'));
