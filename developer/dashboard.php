<?php
require_once "../config/session.php";

require_once "../config/security.php";
require_role('developer');
header('Location: ../dashboard.php');
exit;

// Legacy dashboard route kept as a role-checked redirect.
if (!isset($_SESSION['user_id']) || $_SESSION['role'] !== 'developer') {
    header("Location: ../index.php");
    exit;
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Developer Dashboard - V-Scanner</title>
    <link rel="stylesheet" href="../assets/assets/css/style.css?v=10">
</head>
<body class="dashboard-page">

    <?php include '../includes/sidebar.php'; ?>

    <div class="main-content">
        
        <div class="dashboard-header">
            <div>
                <h1>Developer Operations Desk</h1>
                <p style="color: var(--text-muted); font-size: 14px; margin-top: 5px;">
                    Monitor, verify, and resolve ongoing vulnerability scans.
                </p>
            </div>
            <div class="user-profile">
                <span class="role-badge" style="background-color: rgba(245, 158, 11, 0.15); color: var(--warning-color);">
                    <?php echo htmlspecialchars($_SESSION['role']); ?>
                </span>
                <a href="../auth/logout.php" class="btn-header-logout">Logout</a>
            </div>
        </div>

        <div class="stats-grid">
            <div class="stat-card">
                <h3>Assigned Targets</h3>
                <div class="value">18</div>
            </div>
            
            <div class="stat-card warning">
                <h3>Pending Analysis</h3>
                <div class="value">6</div>
            </div>
            
            <div class="stat-card secure">
                <h3>Scans Certified Secure</h3>
                <div class="value">92</div>
            </div>

            <div class="stat-card critical">
                <h3>Unresolved Vulnerabilities</h3>
                <div class="value">3</div>
            </div>
        </div>

        <div class="dashboard-panel">
            <h2>Operation Queue</h2>
            <p>
                No priority support tickets pending layout verification. Keep tracking the automated network scan reports.
            </p>
        </div>

    </div>

</body>
</html>
