<?php
require_once "../config/session.php";

require_authentication();

// حماية الصفحة: التأكد من تسجيل الدخول وأن الصلاحية مستخدم عادي (user)
if (!isset($_SESSION['user_id']) || $_SESSION['role'] !== 'user') {
    header("Location: ../index.php");
    exit;
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>User Dashboard</title>
    <link rel="stylesheet" href="../assets/assets/css/style.css?v=10">
</head>
<body class="dashboard-page">

    <?php include '../includes/sidebar.php'; ?>

    <div class="main-content">
        <div class="dashboard-header">
            <h1>User Dashboard</h1>
            <div class="user-profile">
                <span class="role-badge"><?php echo htmlspecialchars($_SESSION['role']); ?></span>
                <a href="../auth/logout.php" class="btn-header-logout">Logout</a>
            </div>
        </div>

        <div class="stats-grid">
            <div class="stat-card secure">
                <h3>My Targets</h3>
                <div class="value">5</div>
            </div>
            <div class="stat-card warning">
                <h3>Medium Risks</h3>
                <div class="value">3</div>
            </div>
            <div class="stat-card critical">
                <h3>Critical Flaws</h3>
                <div class="value">1</div>
            </div>
        </div>
    </div>

</body>
</html>
