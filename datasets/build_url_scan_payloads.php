<?php
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

if ($argc < 2 || !is_file($argv[1])) {
    fwrite(STDERR, "Usage: php datasets/build_url_scan_payloads.php <Archive.zip>\n");
    exit(2);
}

$archive = new ZipArchive();
if ($archive->open($argv[1]) !== true) {
    fwrite(STDERR, "Cannot open dataset archive.\n");
    exit(1);
}

$sources = [
    'SQLInjection_XSS_MixDataset.1.0.0.csv' => 'SQLInjection_XSS_MixDataset.1.0.0',
    'SQLInjection_XSS_CommandInjection_MixDataset.1.0.0.csv' => 'SQLInjection_XSS_CommandInjection_MixDataset.1.0.0',
];
$result = ['sqli' => [], 'xss' => []];
$seen = ['sqli' => [], 'xss' => []];
$maxPerSourceAndType = 6;

foreach ($sources as $filename => $sourceLabel) {
    $stream = $archive->getStream($filename);
    if (!$stream) {
        fwrite(STDERR, "Missing dataset CSV: {$filename}\n");
        exit(1);
    }

    $header = fgetcsv($stream);
    if (!is_array($header) || !isset($header[0])) {
        fclose($stream);
        fwrite(STDERR, "Invalid CSV header: {$filename}\n");
        exit(1);
    }
    $columns = array_flip($header);
    foreach (['SQLInjection', 'XSS'] as $requiredLabel) {
        if (!isset($columns[$requiredLabel])) {
            fclose($stream);
            fwrite(STDERR, "Missing column {$requiredLabel} in {$filename}\n");
            exit(1);
        }
    }

    $taken = ['sqli' => 0, 'xss' => 0];
    while (($row = fgetcsv($stream)) !== false) {
        $sentence = trim((string)($row[0] ?? ''));
        if ($sentence === '' || strlen($sentence) > 180 || preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F]/', $sentence)) {
            continue;
        }

        if (($row[$columns['SQLInjection']] ?? '0') === '1.0' && $taken['sqli'] < $maxPerSourceAndType) {
            $lower = strtolower($sentence);
            $looksLikeSqlProbe = str_contains($sentence, "'") || str_contains($sentence, '"');
            $looksLikeCondition = preg_match('/\b(?:or|and)\s+[\'"]?\d+\s*=\s*\d+/i', $sentence) === 1;
            $unsafe = preg_match('/\b(drop|delete|update|insert|create|alter|truncate|grant|revoke|exec|execute|outfile|load_file|shutdown|attach|detach|copy|call|benchmark|sleep|pg_sleep|waitfor|cmd|powershell|union|select)\b/i', $lower) === 1;
            if ($looksLikeSqlProbe && $looksLikeCondition && !$unsafe && !str_contains($sentence, ';') && !isset($seen['sqli'][$sentence])) {
                $seen['sqli'][$sentence] = true;
                $result['sqli'][] = ['source' => $sourceLabel, 'payload' => $sentence];
                $taken['sqli']++;
            }
        }

        if (($row[$columns['XSS']] ?? '0') === '1.0' && $taken['xss'] < $maxPerSourceAndType) {
            $hasEventMarkup = preg_match('/<[^>]+\bon[a-z]+\s*=/i', $sentence) === 1;
            $unsafeMarkup = preg_match('/<\s*script\b|javascript:|https?:\/\/|data:/i', $sentence) === 1;
            if ($hasEventMarkup && !$unsafeMarkup && !isset($seen['xss'][$sentence])) {
                $seen['xss'][$sentence] = true;
                $result['xss'][] = ['source' => $sourceLabel, 'payload' => $sentence];
                $taken['xss']++;
            }
        }

        if ($taken['sqli'] >= $maxPerSourceAndType && $taken['xss'] >= $maxPerSourceAndType) {
            break;
        }
    }
    fclose($stream);
}
$archive->close();

if (!$result['sqli'] || !$result['xss']) {
    fwrite(STDERR, "No safe SQLi/XSS examples were selected from the archive.\n");
    exit(1);
}

$output = __DIR__ . '/url_scan_payloads.json';
if (file_put_contents($output, json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE), LOCK_EX) === false) {
    fwrite(STDERR, "Could not write the selected payload corpus.\n");
    exit(1);
}

echo 'Created ' . $output . ' with ' . count($result['sqli']) . ' SQLi and ' . count($result['xss']) . " XSS examples.\n";
