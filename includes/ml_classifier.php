<?php
/**
 * PHP-to-Python bridge for the Random Forest classifier.
 *
 * Flow (matches the report's sequence diagram):
 *   PHP receives input -> starts ml/predict.py -> sends the payload on stdin
 *   -> Python extracts features and runs the Random Forest -> JSON on stdout
 *   -> PHP decides: Benign = allow, SQLi/XSS = block with 403 and log.
 *
 * proc_open is used with an argument array instead of shell_exec, so the
 * payload never passes through a shell (no command injection possible).
 */
require_once __DIR__ . '/../config/ml.php';
require_once __DIR__ . '/../config/security.php';

/** Run the model on one payload. Returns the decoded result; ['error'=>...] on failure. */
function ml_classify(string $payload): array
{
    $payload = mb_substr($payload, 0, ML_MAX_PAYLOAD, 'UTF-8');
    $started = microtime(true);
    $cmd = [ML_PYTHON_PATH, ML_PREDICT_SCRIPT];
    $spec = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
    $proc = @proc_open($cmd, $spec, $pipes, dirname(ML_PREDICT_SCRIPT), null, ['bypass_shell' => true]);
    if (!is_resource($proc)) {
        return ['error' => 'Python could not be started. Check ML_PYTHON_PATH in config/ml.php.'];
    }
    fwrite($pipes[0], $payload);
    fclose($pipes[0]);
    stream_set_blocking($pipes[1], false);
    stream_set_blocking($pipes[2], false);
    $out = $err = '';
    $deadline = $started + ML_TIMEOUT_SECONDS;
    while (true) {
        $out .= (string)stream_get_contents($pipes[1]);
        $err .= (string)stream_get_contents($pipes[2]);
        $status = proc_get_status($proc);
        if (!$status['running']) {
            $out .= (string)stream_get_contents($pipes[1]);
            break;
        }
        if (microtime(true) > $deadline) {
            proc_terminate($proc);
            fclose($pipes[1]); fclose($pipes[2]); proc_close($proc);
            return ['error' => 'The classifier timed out.'];
        }
        usleep(20000);
    }
    fclose($pipes[1]); fclose($pipes[2]); proc_close($proc);

    $result = json_decode(trim($out), true);
    if (!is_array($result)) {
        error_log('ML classifier output was not JSON: ' . substr($out . ' ' . $err, 0, 500));
        return ['error' => 'The classifier returned an invalid response.'];
    }
    $result['elapsed_ms'] = (int)round((microtime(true) - $started) * 1000);
    if (!isset($result['error'])) {
        // Confidence threshold: low-confidence "attack" guesses are treated as benign.
        $result['is_attack'] = $result['label'] !== 'Benign' && $result['confidence'] >= ML_CONFIDENCE_THRESHOLD;
        if (!$result['is_attack']) $result['decision_label'] = 'Benign';
        else $result['decision_label'] = $result['label'];
    }
    return $result;
}

/** Save one classified request in threat_log and its features in payload_features. Returns log_id. */
function ml_log_request(string $payload, string $field, array $result, int $httpStatus, ?int $userId): ?int
{
    global $pdo;
    try {
        $type = isset($result['error']) ? 'Error' : $result['decision_label'];
        $pdo->prepare('INSERT INTO threat_log(ip_address,user_id,source_field,raw_payload,attack_type,model_label,confidence,http_status,elapsed_ms) VALUES(?,?,?,?,?,?,?,?,?)')
            ->execute([
                client_ip(), $userId, mb_substr($field, 0, 100, 'UTF-8'), mb_substr($payload, 0, ML_MAX_PAYLOAD, 'UTF-8'), $type,
                $result['label'] ?? null, $result['confidence'] ?? null, $httpStatus, $result['elapsed_ms'] ?? null,
            ]);
        $logId = (int)$pdo->lastInsertId();
        if (isset($result['features'])) {
            $f = $result['features'];
            $pdo->prepare('INSERT INTO payload_features(log_id,special_char_ratio,sql_keyword_count,html_tag_count,all_features) VALUES(?,?,?,?,?)')
                ->execute([$logId, min(9.999, (float)$f['special_char_ratio']), (int)$f['sql_keyword_count'], (int)$f['html_tag_count'], json_encode($f)]);
        }
        return $logId;
    } catch (Throwable $e) {
        error_log('Threat log failed: ' . $e->getMessage());
        return null;
    }
}

/**
 * Interceptor helper for any form: classifies every named field.
 * Returns ['blocked'=>bool, 'result'=>array]; when blocked it also sends
 * HTTP 403. Errors fail secure (blocked), as the report requires.
 */
function ml_guard(array $fields, ?int $userId = null): array
{
    $result = [];
    foreach ($fields as $name => $value) {
        if (!is_string($value) || trim($value) === '') continue;
        $result = ml_classify($value);
        $blocked = isset($result['error']) || $result['is_attack'];
        $result['field'] = (string)$name;
        $result['log_id'] = ml_log_request($value, (string)$name, $result, $blocked ? 403 : 200, $userId);
        if ($blocked) {
            http_response_code(403);
            return ['blocked' => true, 'result' => $result];
        }
    }
    return ['blocked' => false, 'result' => $result];
}
