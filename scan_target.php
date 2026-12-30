<?php
require_once __DIR__ . '/config/session.php';
require_once __DIR__ . '/config/security.php';
require_role(['admin', 'developer']);
$role = $_SESSION['role'];

$success_message = '';
$error_message = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'add_target') {
    if (!csrf_check($_POST['csrf_token'] ?? '')) {
        $error_message = 'Invalid security token. Please try again.';
    } else {
        $target_name = trim($_POST['target_name'] ?? '');
        $target_url = trim($_POST['target_url'] ?? '');
        $scan_type = $_POST['scan_type'] ?? '';
        // Keep the scanner's existing default depth without asking users to choose one.
        $scan_depth = 'basic';
        $description = trim($_POST['description'] ?? '');

        $errors = [];

        if ($target_name === '') {
            $errors[] = 'Target name is required.';
        } elseif (mb_strlen($target_name) > 255) {
            $errors[] = 'Target name must not exceed 255 characters.';
        }

        if (empty($_POST['authorization_confirmed'])) $errors[] = 'Confirm that you own the website or have written permission to test it.';
        if ($target_url === '') {
            $errors[] = 'Target URL is required.';
        } elseif (!filter_var($target_url, FILTER_VALIDATE_URL)) {
            $errors[] = 'Please enter a valid URL.';
        } elseif (!in_array(parse_url($target_url, PHP_URL_SCHEME), ['http', 'https'], true)) {
            $errors[] = 'URL must start with http:// or https://.';
        }

        $valid_types = ['full', 'sql_injection', 'xss'];
        if (!in_array($scan_type, $valid_types, true)) {
            $errors[] = 'Please select a valid scan type.';
        }

        if (mb_strlen($description) > 5000) {
            $errors[] = 'Description must not exceed 5000 characters.';
        }

        if (empty($errors)) {
            try {
                $stmt = $pdo->prepare("INSERT INTO scan_targets (user_id,target_name,target_url,scan_type,scan_depth,description,status,authorization_confirmed,authorized_at,authorized_ip) VALUES (:user_id,:target_name,:target_url,:scan_type,:scan_depth,:description,'pending',1,NOW(),:ip)");
                $stmt->execute([
                    ':user_id' => $_SESSION['user_id'],
                    ':target_name' => $target_name,
                    ':target_url' => $target_url,
                    ':scan_type' => $scan_type,
                    ':scan_depth' => $scan_depth,
                    ':description' => $description ?: null,
                    ':ip' => $_SERVER['REMOTE_ADDR'] ?? null,
                ]);
                $scan_id = (int)$pdo->lastInsertId();
                audit_log($_SESSION['user_id'], 'url_scan_queued', 'scan_target_id='.$scan_id);

                require_once __DIR__.'/includes/worker_trigger.php';
                trigger_scan_worker();

                $_SESSION['scan_success'] = 'Target added successfully. Scan will start shortly.';
                $_SESSION['scan_success_id'] = $scan_id;
                header("Location: scan_target.php");
                exit;
            } catch (PDOException $e) {
                error_log('Scan target insert failed: '.$e->getMessage());
                $error_message = 'The scan could not be queued. Please try again.';
            }
        } else {
            $error_message = implode(' ', $errors);
        }
    }
}

if (isset($_SESSION['scan_success'])) {
    $success_message = $_SESSION['scan_success'];
    unset($_SESSION['scan_success']);
}
$success_id = (int)($_SESSION['scan_success_id'] ?? 0);
unset($_SESSION['scan_success_id']);

try {
    $stmt = $pdo->prepare("
        SELECT id, target_name, target_url, scan_type, status, created_at
        FROM scan_targets
        WHERE user_id = :user_id
        ORDER BY created_at DESC
        LIMIT 10
    ");
    $stmt->execute([':user_id' => $_SESSION['user_id']]);
    $recent_targets = $stmt->fetchAll(PDO::FETCH_ASSOC);
} catch (PDOException $e) {
    $recent_targets = [];
}

$scan_type_labels = [
    'full' => 'Full Scan',
    'sql_injection' => 'SQL Injection Scan',
    'xss' => 'XSS Scan',
];

$status_labels = [
    'pending' => 'Pending',
    'in_progress' => 'In Progress',
    'completed' => 'Completed',
    'failed' => 'Failed',
];

$role_label = $role === 'admin' ? 'Administrator' : 'Staff';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Scan Targets - V-Scanner</title>
    <link rel="stylesheet" href="assets/assets/css/style.css?v=10">
    <link rel="stylesheet" href="assets/assets/css/scan_target.css?v=scan-progress-2">
</head>
<body class="dashboard-page">

    <?php include 'includes/sidebar.php'; ?>

    <div class="main-content">
        <div class="dashboard-header">
            <div>
                <h1>Scan Targets</h1>
                <p style="color: var(--text-muted); font-size: 14px; margin-top: 5px;">
                    Configure and launch vulnerability scans against your targets.
                </p>
            </div>
            <div class="user-profile">
                <span class="role-badge">
                    <?php echo htmlspecialchars($role_label); ?>
                </span>
                <a href="auth/logout.php" class="btn-header-logout">Logout</a>
            </div>
        </div>

        <?php if ($success_message): ?>
            <div class="alert success"><?php echo htmlspecialchars($success_message); ?> <span id="queued-status" class="status-badge pending" role="status" aria-live="polite">Pending</span></div>
        <?php endif; ?>

        <?php if ($error_message): ?>
            <div class="alert error"><?php echo htmlspecialchars($error_message); ?></div>
        <?php endif; ?>

        <div class="scan-form-card">
            <h2>New Scan Target</h2>
            <p class="subtitle">Enter the details of the target you want to scan.</p>

            <form id="scan-target-form" method="POST" action="scan_target.php" novalidate>
                <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars(csrf_token(), ENT_QUOTES, 'UTF-8'); ?>">
                <input type="hidden" name="action" value="add_target">

                <div class="form-group">
                    <label for="target_name">Target Name <span class="required">*</span></label>
                    <div class="input-icon-wrapper">
                        <span class="icon">&#127758;</span>
                        <input type="text" id="target_name" name="target_name"
                               placeholder="e.g. Company Website"
                               value="<?php echo htmlspecialchars($_POST['target_name'] ?? ''); ?>"
                               maxlength="255" required>
                    </div>
                    <div class="field-error" id="name-error"></div>
                </div>

                <div class="form-group"><label><input type="checkbox" name="authorization_confirmed" value="1" required> I confirm I own this website or have written permission to test it.</label></div>

                <div class="form-group">
                    <label for="target_url">Target URL <span class="required">*</span></label>
                    <div class="input-icon-wrapper">
                        <span class="icon">&#128279;</span>
                        <input type="url" id="target_url" name="target_url"
                               placeholder="https://example.com"
                               value="<?php echo htmlspecialchars($_POST['target_url'] ?? ''); ?>"
                               required>
                    </div>
                    <div class="field-error" id="url-error"></div>
                </div>

                <div class="form-group">
                        <label for="scan_type">Scan Type <span class="required">*</span></label>
                        <div class="input-icon-wrapper">
                            <span class="icon">&#128737;</span>
                            <select id="scan_type" name="scan_type" required>
                                <option value="" disabled <?php echo empty($_POST['scan_type']) ? 'selected' : ''; ?>>Select scan type</option>
                                <option value="full" <?php echo ($_POST['scan_type'] ?? '') === 'full' ? 'selected' : ''; ?>>Full Scan</option>
                                <option value="sql_injection" <?php echo ($_POST['scan_type'] ?? '') === 'sql_injection' ? 'selected' : ''; ?>>SQL Injection Scan</option>
                                <option value="xss" <?php echo ($_POST['scan_type'] ?? '') === 'xss' ? 'selected' : ''; ?>>XSS Scan</option>
                            </select>
                        </div>
                        <div class="field-error" id="type-error"></div>
                </div>

                <div class="form-group">
                    <label for="description">Description</label>
                    <textarea id="description" name="description"
                              placeholder="Optional notes or additional information about this target..." style="padding-left: 16px;"
                              maxlength="5000"><?php echo htmlspecialchars($_POST['description'] ?? ''); ?></textarea>
                </div>

                <button type="submit" class="btn-primary">
                    &#9654; Start Scan
                </button>
            </form>
        </div>

        <?php if (!empty($recent_targets)): ?>
        <div class="recent-targets-panel">
            <h3>Recently Added Targets</h3>
            <div class="target-cards">
                <?php foreach ($recent_targets as $t): ?>
                <div class="target-card">
                    <div class="card-top">
                        <span class="card-title"><?php echo htmlspecialchars($t['target_name']); ?></span>
                        <span class="status-badge <?php echo htmlspecialchars($t['status']); ?>" data-status-badge role="status" aria-live="polite"><?php echo htmlspecialchars($status_labels[$t['status']] ?? $t['status']); ?></span>
                    </div>
                    <div class="card-url" title="<?php echo htmlspecialchars($t['target_url']); ?>"><?php echo htmlspecialchars($t['target_url']); ?></div>
                    <div class="card-meta">
                        <span class="meta-item">
                            <span class="meta-label">Type</span>
                            <span class="scan-type-tag"><?php echo htmlspecialchars($scan_type_labels[$t['scan_type']] ?? $t['scan_type']); ?></span>
                        </span>
                        <span class="meta-item">
                            <span class="meta-label">Created</span>
                            <span class="meta-value"><?php echo htmlspecialchars(date('M j, H:i', strtotime($t['created_at']))); ?></span>
                        </span>
                    </div>
                    <?php
                    $progress = [
                        'pending' => ['Waiting for the scan worker', 12, '1 / 3'],
                        'in_progress' => ['Scanning pages and testing inputs', 58, '2 / 3'],
                        'completed' => ['Scan completed — report is ready', 100, '3 / 3'],
                        'failed' => ['Scan failed — check the report status', 100, 'Failed'],
                    ][$t['status']] ?? ['Scan status unavailable', 0, '—'];
                    ?>
                    <div class="scan-progress scan-progress--<?php echo htmlspecialchars($t['status']); ?>" data-scan-id="<?php echo (int)$t['id']; ?>" data-scan-status="<?php echo htmlspecialchars($t['status']); ?>" role="status" aria-live="polite">
                        <div class="scan-progress-heading"><span data-progress-message><?php echo htmlspecialchars($progress[0]); ?></span><strong data-progress-step><?php echo htmlspecialchars($progress[2]); ?></strong></div>
                        <div class="scan-progress-track" aria-hidden="true"><span data-progress-fill style="width: <?php echo (int)$progress[1]; ?>%"></span></div>
                        <div class="scan-progress-stages"><span class="<?php echo in_array($t['status'], ['pending','in_progress','completed'], true) ? 'stage-done' : ''; ?>">Queued</span><span class="<?php echo in_array($t['status'], ['in_progress','completed'], true) ? 'stage-done' : ''; ?>">Scanning</span><span class="<?php echo $t['status'] === 'completed' ? 'stage-done' : ''; ?>"><?php echo $t['status'] === 'failed' ? 'Failed' : 'Completed'; ?></span></div>
                    </div>
                </div>
                <?php endforeach; ?>
            </div>
        </div>
        <?php endif; ?>

    </div>

    <script src="assets/js/scan_target.js?v=scan-progress-2"></script>
</body>
</html>
