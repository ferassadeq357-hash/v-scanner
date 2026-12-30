<?php
require_once __DIR__.'/../config/session.php';require_once __DIR__.'/../config/security.php';require_role('admin');$s=$pdo->query("SELECT `value` FROM settings WHERE `key`='lab_mode'");$enabled=$s->fetchColumn()==='1';$msg='';if($_SERVER['REQUEST_METHOD']==='POST'){if(!csrf_check($_POST['csrf_token']??'')){http_response_code(400);exit('Invalid request');}$enabled=isset($_POST['lab_mode']);$pdo->prepare("INSERT INTO settings(`key`,`value`) VALUES('lab_mode',?) ON DUPLICATE KEY UPDATE `value`=VALUES(`value`)")->execute([$enabled?'1':'0']);audit_log($_SESSION['user_id'],'lab_mode_changed',$enabled?'enabled':'disabled');$msg='Setting saved.';}
?><!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Scanner Settings</title>
    <link rel="stylesheet" href="../assets/assets/css/style.css?v=10">
    <link rel="stylesheet" href="../assets/assets/css/settings.css?v=1">
</head>
<body class="dashboard-page scanner-settings-page">
<?php include '../includes/sidebar.php'; ?>
<main class="main-content">
    <header class="settings-header">
        <div>
            <span class="settings-eyebrow">CONFIGURATION</span>
            <h1>Scanner Settings</h1>
            <p>Control which network targets administrators can scan.</p>
        </div>
        <span class="settings-state <?=$enabled?'state-on':'state-off'?>"><i></i><?=$enabled?'Lab mode enabled':'Lab mode disabled'?></span>
    </header>

    <?php if($msg): ?><div class="alert success settings-alert" role="status"><?=h($msg)?></div><?php endif; ?>

    <form method="post" class="settings-card">
        <input type="hidden" name="csrf_token" value="<?=h(csrf_token())?>">
        <div class="settings-card-heading">
            <div class="settings-icon" aria-hidden="true">
                <svg viewBox="0 0 24 24"><path d="M12 3 4.5 6v5.3c0 4.5 3.1 7.8 7.5 9.7 4.4-1.9 7.5-5.2 7.5-9.7V6L12 3Z"/><path d="M8.5 12h7M12 8.5v7"/></svg>
            </div>
            <div><h2>Lab mode</h2><p>Allow administrator scans to reach private and local networks.</p></div>
        </div>

        <label class="settings-toggle-row" for="lab-mode">
            <span class="settings-toggle-copy">
                <strong>Enable private target scanning</strong>
                <span>Applies to administrator scans only.</span>
            </span>
            <span class="settings-switch">
                <input id="lab-mode" type="checkbox" name="lab_mode" <?=$enabled?'checked':''?> aria-describedby="lab-mode-description">
                <span class="settings-switch-track" aria-hidden="true"></span>
            </span>
        </label>

        <div class="settings-info" id="lab-mode-description">
            <span class="settings-info-icon" aria-hidden="true">i</span>
            <p>When enabled, administrators may scan public, localhost, and RFC1918/IPv6 unique-local targets. Staff scans remain blocked from private addresses. Link-local and reserved ranges remain blocked.</p>
        </div>

        <div class="settings-card-footer">
            <span>Changes are recorded in the audit log.</span>
            <button class="settings-save-btn" type="submit">
                <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 4h12l3 3v13H4V4h1Zm2 0v6h10V4M8 20v-7h8v7"/></svg>
                Save settings
            </button>
        </div>
    </form>
</main>
</body>
</html>
